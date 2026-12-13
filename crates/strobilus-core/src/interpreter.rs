/*
 * Copyright 2026 Cybersecurity Lab, University of Udine or its affiliates. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! Execution of obligations, following Lean `Strobilus/Command/Command.lean`
//! and `Strobilus/Command/BasicCommand.lean`.

use cedar_policy_core::ast::{
    EntityUID, Expr, Literal, PartialValue, Request, SlotEnv, StaticallyTyped, Value, ValueKind,
};
use cedar_policy_core::{authorizer::Decision, evaluator::Evaluator, extensions::Extensions};
use smol_str::SmolStr;
use std::collections::{BTreeMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

use crate::ast::Command;
use crate::ast::{CommandSet, command::CommandKind};
use crate::authorizer::EvaluationResult;
use crate::entities::{EntityStore, EntityStoreError};

mod error;
#[cfg(test)]
pub(crate) mod tests;

pub use error::{CommandName, ExecutionError, ExpectedType};

/// Runs the obligations of a [`CommandSet`].
#[derive(Debug, Clone)]
pub struct Interpreter {
    commands: Arc<CommandSet>,
}

impl Interpreter {
    pub fn new(commands: CommandSet) -> Self {
        Self {
            commands: Arc::new(commands),
        }
    }

    /// The obligation that runs after `decision`.
    pub fn obligation(&self, decision: Decision) -> &Command {
        match decision {
            Decision::Allow => &self.commands.on_allow,
            Decision::Deny => &self.commands.on_deny,
        }
    }

    /// Runs the obligation for `result.decision` on `store` and returns the
    /// updated store (Lean `RunObligation`).
    ///
    /// While the obligation runs, the store also contains the entities
    /// `Justification::"Permits"` and `Justification::"Forbids"`, whose
    /// `satisfied` and `unsatisfied` attributes list the `@strobilus_id`s of
    /// the policies in `result`. They are removed before the store is
    /// returned.
    ///
    /// # Errors
    /// The first error raised by the obligation. `store` is consumed either
    /// way: callers keep a copy if they need the state before the request.
    pub fn execute<S: EntityStore>(
        &self,
        request: &Request,
        result: &EvaluationResult,
        store: S,
    ) -> Result<S, ExecutionError> {
        let store = create_justification(result, store)
            .map_err(|error| ExecutionError::Justification { error })?;
        let store = run_command(self.obligation(result.decision), request, store)?;
        remove_justification(store).map_err(|error| ExecutionError::Justification { error })
    }
}

/// Runs `command` on `store` and returns the updated store (Lean
/// `RunCommand`).
///
/// Every expression is evaluated against the store produced by the commands
/// before it: a sequence runs its second command on the store returned by
/// the first, and an `if` evaluates its condition on the current store.
/// Basic commands follow Lean `RunBasicCommand`, evaluating and checking
/// their arguments in the same order, so the same error is reported first.
///
/// # Errors
/// The first error raised by a command; the commands after it do not run.
pub fn run_command<S: EntityStore>(
    command: &Command,
    request: &Request,
    mut store: S,
) -> Result<S, ExecutionError> {
    // A worklist rather than recursion: sequences nest to the right, so the
    // recursion depth would grow with the length of the obligation.
    let mut pending = vec![command];
    while let Some(command) = pending.pop() {
        store = match command.inner_kind() {
            CommandKind::Skip => store,
            CommandKind::Sequence(first, second) => {
                pending.push(second);
                pending.push(first);
                store
            }
            CommandKind::IfThenElse(condition, then_command, else_command) => {
                let step = Step::new(CommandName::If, request);
                let value = step.evaluate(condition, &store)?;
                match value.value_kind() {
                    ValueKind::Lit(Literal::Bool(true)) => pending.push(then_command),
                    ValueKind::Lit(Literal::Bool(false)) => pending.push(else_command),
                    _ => return Err(step.type_error(ExpectedType::Bool, &value, condition)),
                }
                store
            }
            CommandKind::UpdateAttribute(uid_expr, attr, value_expr) => {
                let step = Step::new(CommandName::UpdateAttribute, request);
                let uid = step.evaluate_uid(uid_expr, &store)?;
                let value = step.evaluate(value_expr, &store)?;
                store
                    .update_attribute(&uid, attr.into(), value)
                    .map_err(|error| step.store_error(error, uid_expr))?
            }
            CommandKind::RemoveAttribute(uid_expr, attr) => {
                let step = Step::new(CommandName::RemoveAttribute, request);
                let uid = step.evaluate_uid(uid_expr, &store)?;
                store
                    .remove_attribute(&uid, attr)
                    .map_err(|error| step.store_error(error, uid_expr))?
            }
            CommandKind::AddParent(uid_expr, parent_expr) => {
                let step = Step::new(CommandName::AddParent, request);
                let uid = step.evaluate_uid(uid_expr, &store)?;
                let parent = step.evaluate_uid(parent_expr, &store)?;
                store
                    .add_parent(&uid, parent)
                    .map_err(|error| step.store_error(error, uid_expr))?
            }
            CommandKind::RemoveParent(uid_expr, parent_expr) => {
                let step = Step::new(CommandName::RemoveParent, request);
                let uid = step.evaluate_uid(uid_expr, &store)?;
                let parent = step.evaluate_uid(parent_expr, &store)?;
                store
                    .remove_parent(&uid, &parent)
                    .map_err(|error| step.store_error(error, uid_expr))?
            }
            CommandKind::UpdateEntity(uid_expr, attrs_expr, ancestors_expr, tags_expr) => {
                let step = Step::new(CommandName::UpdateEntity, request);
                let uid = step.evaluate_uid(uid_expr, &store)?;
                let attrs = step.evaluate(attrs_expr, &store)?;
                let ancestors = step.evaluate(ancestors_expr, &store)?;
                let attrs = step.record(&attrs, attrs_expr)?;
                let ancestors = step.uid_set(&ancestors, ancestors_expr)?;
                // The tags argument has no Lean counterpart; it is evaluated
                // and checked after everything Lean checks.
                let tags = step.evaluate(tags_expr, &store)?;
                let tags = step.record(&tags, tags_expr)?;
                store
                    .update_entity(uid, attrs, ancestors, tags)
                    .map_err(|error| step.store_error(error, uid_expr))?
            }
            CommandKind::RemoveEntity(uid_expr) => {
                let step = Step::new(CommandName::RemoveEntity, request);
                let uid = step.evaluate_uid(uid_expr, &store)?;
                store
                    .remove_entity(&uid)
                    .map_err(|error| step.store_error(error, uid_expr))?
            }
        };
    }
    Ok(store)
}

/// Evaluation of the arguments of one command, with the context needed to
/// report errors.
struct Step<'a> {
    command: CommandName,
    request: &'a Request,
}

impl<'a> Step<'a> {
    fn new(command: CommandName, request: &'a Request) -> Self {
        Self { command, request }
    }

    /// Lean `evaluate`, on the current store.
    fn evaluate(&self, expr: &Expr, store: &impl EntityStore) -> Result<Value, ExecutionError> {
        // Same extensions as Cedar's authorizer, so obligations can call
        // every extension function that policies can.
        Evaluator::new(
            self.request.clone(),
            store.entities(),
            Extensions::all_available(),
        )
        .interpret(expr, &SlotEnv::new())
        .map_err(|error| ExecutionError::Evaluation {
            command: self.command,
            error: Box::new(error),
            source_loc: expr.source_loc().cloned(),
        })
    }

    /// Lean `evaluate` followed by `Value.asEntityUID`.
    fn evaluate_uid(
        &self,
        expr: &Expr,
        store: &impl EntityStore,
    ) -> Result<EntityUID, ExecutionError> {
        let value = self.evaluate(expr, store)?;
        self.uid(&value, expr)
    }

    fn uid(&self, value: &Value, expr: &Expr) -> Result<EntityUID, ExecutionError> {
        match value.value_kind() {
            ValueKind::Lit(Literal::EntityUID(uid)) => Ok(uid.as_ref().clone()),
            _ => Err(self.type_error(ExpectedType::EntityUid, value, expr)),
        }
    }

    fn record(
        &self,
        value: &Value,
        expr: &Expr,
    ) -> Result<BTreeMap<SmolStr, PartialValue>, ExecutionError> {
        match value.value_kind() {
            ValueKind::Record(record) => Ok(record
                .iter()
                .map(|(key, value)| (key.clone(), PartialValue::from(value.clone())))
                .collect()),
            _ => Err(self.type_error(ExpectedType::Record, value, expr)),
        }
    }

    /// Lean `ancestorsSetVal.mapOrErr Value.asEntityUID typeError`.
    fn uid_set(&self, value: &Value, expr: &Expr) -> Result<HashSet<EntityUID>, ExecutionError> {
        match value.value_kind() {
            ValueKind::Set(set) => set
                .authoritative
                .iter()
                .map(|element| self.uid(element, expr))
                .collect(),
            _ => Err(self.type_error(ExpectedType::Set, value, expr)),
        }
    }

    fn type_error(&self, expected: ExpectedType, actual: &Value, expr: &Expr) -> ExecutionError {
        ExecutionError::TypeError {
            command: self.command,
            expected,
            actual: Box::new(actual.type_of()),
            source_loc: expr.source_loc().cloned(),
        }
    }

    fn store_error(&self, error: EntityStoreError, uid_expr: &Expr) -> ExecutionError {
        let source_loc = uid_expr.source_loc().cloned();
        match error {
            EntityStoreError::EntityDoesNotExist(uid) => ExecutionError::EntityDoesNotExist {
                command: self.command,
                uid,
                source_loc,
            },
            EntityStoreError::Entities(error) => ExecutionError::Store {
                command: self.command,
                error,
                source_loc,
            },
        }
    }
}

const JUSTIFICATION_PERMITS: &str = r#"Justification::"Permits""#;
const JUSTIFICATION_FORBIDS: &str = r#"Justification::"Forbids""#;

fn justification_uid(uid: &str) -> EntityUID {
    EntityUID::from_str(uid).expect("Justification UIDs are valid entity UIDs")
}

/// Adds the entities `Justification::"Permits"` and `Justification::"Forbids"`.
fn create_justification<S: EntityStore>(
    result: &EvaluationResult,
    store: S,
) -> Result<S, EntityStoreError> {
    let justification = |satisfied: &[String], unsatisfied: &[String]| {
        BTreeMap::from([
            (
                SmolStr::new("satisfied"),
                PartialValue::from(Value::from(satisfied.to_vec())),
            ),
            (
                SmolStr::new("unsatisfied"),
                PartialValue::from(Value::from(unsatisfied.to_vec())),
            ),
        ])
    };
    store
        .update_entity(
            justification_uid(JUSTIFICATION_PERMITS),
            justification(&result.satisfied_permits, &result.false_permits),
            HashSet::new(),
            BTreeMap::new(),
        )?
        .update_entity(
            justification_uid(JUSTIFICATION_FORBIDS),
            justification(&result.satisfied_forbids, &result.false_forbids),
            HashSet::new(),
            BTreeMap::new(),
        )
}

/// Removes the entities added by [`create_justification`].
fn remove_justification<S: EntityStore>(store: S) -> Result<S, EntityStoreError> {
    store
        .remove_entity(&justification_uid(JUSTIFICATION_PERMITS))?
        .remove_entity(&justification_uid(JUSTIFICATION_FORBIDS))
}

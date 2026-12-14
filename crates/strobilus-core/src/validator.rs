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

//! Typechecking of obligations, following Lean
//! `Strobilus/Validation/Typechecker.lean` (command rules),
//! `CapabilitiesUpdate.lean` (capability filters) and `Validator.lean`
//! (request environments).
//!
//! Expressions are typed by Cedar's strict typechecker, the Rust
//! counterpart of Lean `typeOf`. The two are not identical: Cedar types
//! `==` between non-entity literals as `Bool` (Lean: `True`/`False`) and
//! resolves `action ==` per request environment (Lean: `Bool`). See
//! `StrobilusValidator` in the `strobilus` crate for the consequences.

use std::collections::{BTreeMap, HashMap};
use std::ptr;
use std::sync::Arc;

use cedar_policy_core::{
    ast::{EntityType, EntityUID, Expr, ExprKind, Literal, PolicyID},
    parser::Loc,
    validator::{
        ValidationMode, ValidatorEntityType, ValidatorEntityTypeKind, ValidatorSchema,
        typecheck::{SingleEnvTypechecker, TypecheckAnswer},
        types::{
            AttributeType, Attributes, Capability, CapabilitySet, EntityRecordKind, OpenTag, Type,
        },
    },
};
use smol_str::SmolStr;

use crate::{
    ast::{Command, CommandSet, command::CommandKind},
    interpreter::CommandName,
};

#[cfg(test)]
mod tests;
pub mod validation_result;

pub use validation_result::{StrobilusTypeError, StrobilusTypeWarning, StrobilusValidationResult};

/// Typechecks the obligations of a [`CommandSet`] against a schema.
#[derive(Debug, Clone)]
pub struct Validator {
    commands: CommandSet,
    schema: ValidatorSchema,
}

impl Validator {
    pub fn new(commands: CommandSet, schema: ValidatorSchema) -> Self {
        Self { commands, schema }
    }

    /// Typechecks the `on allow` and the `on deny` obligation, each from no
    /// known attributes, in every request environment of the schema (Lean
    /// `typecheckObligationWithEnvironments` on `Schema.environments`).
    ///
    /// Lean stops at the first error. Here each command reports the first
    /// check it fails, in Lean's order, and the commands after it are
    /// typechecked with the known attributes from before the failing
    /// command; an `if` whose condition fails is skipped. Up to the
    /// expression typing, which Cedar's typechecker does in place of Lean
    /// `typeOf`, an obligation therefore has errors exactly when Lean
    /// rejects it.
    pub fn validate(&self) -> StrobilusValidationResult {
        let on_allow = PolicyID::from_string("on allow");
        let on_deny = PolicyID::from_string("on deny");
        let mut envs: Vec<_> = self
            .schema
            .unlinked_request_envs(ValidationMode::Strict)
            .collect();
        // The schema keeps actions in a `HashMap`: a fixed order makes the
        // errors kept among duplicates, and so the result, deterministic.
        envs.sort_by(|a, b| {
            (
                a.action_entity_uid(),
                a.principal_entity_type(),
                a.resource_entity_type(),
            )
                .cmp(&(
                    b.action_entity_uid(),
                    b.principal_entity_type(),
                    b.resource_entity_type(),
                ))
        });

        let mut diagnostics = Diagnostics::default();
        for env in &envs {
            for (policy_id, obligation) in [
                (&on_allow, &*self.commands.on_allow),
                (&on_deny, &*self.commands.on_deny),
            ] {
                let checker = EnvChecker {
                    schema: &self.schema,
                    typechecker: SingleEnvTypechecker::new(
                        &self.schema,
                        ValidationMode::Strict,
                        policy_id,
                        env,
                    ),
                };
                checker.command(obligation, CapabilitySet::new(), &mut diagnostics);
            }
        }
        diagnostics.into_result()
    }
}

type Checked<T> = Result<T, Vec<StrobilusTypeError>>;

/// The attribute of the record that [`EnvChecker::type_of`] wraps an
/// expression in.
const WRAPPED: &str = "value";

/// Typechecks commands in one request environment (Lean `TypeEnv`).
struct EnvChecker<'s> {
    schema: &'s ValidatorSchema,
    typechecker: SingleEnvTypechecker<'s>,
}

impl<'s> EnvChecker<'s> {
    /// Lean `typeOfCommand`: returns the capabilities after `command`. On
    /// error, the error is recorded and `caps` is returned unchanged.
    fn command<'c>(
        &self,
        mut command: &'c Command,
        mut caps: CapabilitySet<'c>,
        diagnostics: &mut Diagnostics,
    ) -> CapabilitySet<'c> {
        // Sequences nest to the right: a loop keeps the recursion depth
        // independent of the length of the obligation.
        while let CommandKind::Sequence(first, second) = command.inner_kind() {
            caps = self.command(first, caps, diagnostics);
            command = second;
        }
        let result = match command.inner_kind() {
            // `Sequence` is handled by the loop above.
            CommandKind::Skip | CommandKind::Sequence(..) => return caps,
            CommandKind::IfThenElse(condition, then_command, else_command) => {
                return self.conditional(
                    command,
                    condition,
                    then_command,
                    else_command,
                    caps,
                    diagnostics,
                );
            }
            CommandKind::UpdateAttribute(uid, attr, value) => {
                self.update_attribute(command, uid, attr, value, &caps)
            }
            CommandKind::RemoveAttribute(uid, attr) => {
                self.remove_attribute(command, uid, attr, &caps)
            }
            CommandKind::AddParent(uid, parent) => {
                self.parent(CommandName::AddParent, uid, parent, &caps)
            }
            CommandKind::RemoveParent(uid, parent) => {
                self.parent(CommandName::RemoveParent, uid, parent, &caps)
            }
            CommandKind::UpdateEntity(uid, attrs, parents) => {
                self.update_entity(command, uid, attrs, parents, &caps)
            }
            CommandKind::RemoveEntity(uid) => self.remove_entity(command, uid, &caps),
        };
        match result {
            Ok(caps) => caps,
            Err(errors) => {
                diagnostics.errors.extend(errors);
                caps
            }
        }
    }

    /// The `.conditional` case of Lean `typeOfCommand`. As in Lean, a
    /// branch that cannot run is not typechecked.
    fn conditional<'c>(
        &self,
        command: &'c Command,
        condition: &'c Expr,
        then_command: &'c Command,
        else_command: &'c Command,
        caps: CapabilitySet<'c>,
        diagnostics: &mut Diagnostics,
    ) -> CapabilitySet<'c> {
        let condition_type = match self.type_of(CommandName::If, &caps, condition) {
            Ok(Type::True) => ConditionType::True,
            Ok(Type::False) => ConditionType::False,
            Ok(ty) if ty == Type::primitive_boolean() => ConditionType::Bool,
            Ok(ty) => {
                diagnostics
                    .errors
                    .push(StrobilusTypeError::NonBooleanCondition {
                        actual: Box::new(ty),
                        source_loc: condition.source_loc().cloned(),
                    });
                return caps;
            }
            Err(errors) => {
                diagnostics.errors.extend(errors);
                return caps;
            }
        };
        diagnostics.condition(command, condition, condition_type);
        match condition_type {
            ConditionType::True => {
                let then_caps = caps.union(&self.condition_capabilities(&caps, condition));
                self.command(then_command, then_caps, diagnostics)
            }
            ConditionType::False => self.command(else_command, caps, diagnostics),
            ConditionType::Bool => {
                let then_caps = caps.union(&self.condition_capabilities(&caps, condition));
                let then_caps = self.command(then_command, then_caps, diagnostics);
                let else_caps = self.command(else_command, caps, diagnostics);
                then_caps.intersect(&else_caps)
            }
        }
    }

    /// Lean `typeOfUpdateAttribute`.
    fn update_attribute<'c>(
        &self,
        command: &'c Command,
        uid: &'c Expr,
        attr: &str,
        value: &'c Expr,
        caps: &CapabilitySet<'c>,
    ) -> Checked<CapabilitySet<'c>> {
        let name = CommandName::UpdateAttribute;
        let uid_type = self.type_of(name, caps, uid)?;
        let value_type = self.type_of(name, caps, value)?;
        let entity_type = expect_entity_type(name, uid_type, uid)?;
        let entity = self.entity_schema(name, &entity_type, uid)?;
        let attr_type = attribute(name, entity, &entity_type, attr, command.source_loc())?;
        // Lean compares the types with `=`: no subtyping.
        if attr_type.attr_type != value_type {
            return Err(vec![StrobilusTypeError::AttributeTypeMismatch {
                command: name,
                entity_type: Box::new(entity_type),
                attr: attr.into(),
                expected: Box::new(attr_type.attr_type.clone()),
                actual: Box::new(value_type),
                source_loc: value.source_loc().cloned(),
            }]);
        }
        let set = CapabilitySet::singleton(Capability::new_attribute(uid, attr.into()));
        Ok(caps.union(&set).filta(attr))
    }

    /// Lean `typeOfRemoveAttribute`.
    fn remove_attribute<'c>(
        &self,
        command: &'c Command,
        uid: &'c Expr,
        attr: &str,
        caps: &CapabilitySet<'c>,
    ) -> Checked<CapabilitySet<'c>> {
        let name = CommandName::RemoveAttribute;
        let uid_type = self.type_of(name, caps, uid)?;
        let entity_type = expect_entity_type(name, uid_type, uid)?;
        let entity = self.entity_schema(name, &entity_type, uid)?;
        let attr_type = attribute(name, entity, &entity_type, attr, command.source_loc())?;
        if attr_type.is_required {
            return Err(vec![StrobilusTypeError::RequiredAttribute {
                entity_type: Box::new(entity_type),
                attr: attr.into(),
                source_loc: command.source_loc().cloned(),
            }]);
        }
        // Lean `filtₐ₂`.
        Ok(caps.filta(attr).remove_attribute_caps(attr))
    }

    /// Lean `typeOfAddParent` and `typeOfRemoveParent`, which are the same.
    fn parent<'c>(
        &self,
        name: CommandName,
        uid: &'c Expr,
        parent: &'c Expr,
        caps: &CapabilitySet<'c>,
    ) -> Checked<CapabilitySet<'c>> {
        let uid_type = self.type_of(name, caps, uid)?;
        let parent_type = self.type_of(name, caps, parent)?;
        let entity_type = expect_entity_type(name, uid_type, uid)?;
        let parent_type = expect_entity_type(name, parent_type, parent)?;
        let entity = self.entity_schema(name, &entity_type, uid)?;
        self.check_parent_type(name, entity, &parent_type, parent)?;
        Ok(caps.filtp())
    }

    /// Lean `typeOfUpdateEntity`.
    fn update_entity<'c>(
        &self,
        command: &'c Command,
        uid: &'c Expr,
        attrs: &'c Expr,
        parents: &'c Expr,
        caps: &CapabilitySet<'c>,
    ) -> Checked<CapabilitySet<'c>> {
        let name = CommandName::UpdateEntity;
        let uid_type = self.type_of(name, caps, uid)?;
        let attrs_type = self.type_of(name, caps, attrs)?;
        let entity_type = expect_entity_type(name, uid_type, uid)?;
        let record = match attrs_type {
            Type::EntityOrRecord(EntityRecordKind::Record { attrs: record, .. }) => record,
            actual => {
                return Err(vec![StrobilusTypeError::ExpectedRecord {
                    actual: Box::new(actual),
                    source_loc: attrs.source_loc().cloned(),
                }]);
            }
        };
        let entity = self.entity_schema(name, &entity_type, uid)?;
        validate_attrs(&record, &entity_type, entity, attrs.source_loc())?;

        let ExprKind::Set(elements) = parents.expr_kind() else {
            let actual = self.type_of(name, caps, parents)?;
            return Err(vec![StrobilusTypeError::ParentsNotASetLiteral {
                actual: Box::new(actual),
                source_loc: parents.source_loc().cloned(),
            }]);
        };
        // Lean `makeListOfEntityType` types every parent before
        // `unsupportedEntityTypes` checks them.
        let parent_types = elements
            .iter()
            .map(|element| {
                let ty = self.type_of(name, caps, element)?;
                expect_entity_type(name, ty, element)
            })
            .collect::<Checked<Vec<_>>>()?;
        for (parent_type, element) in parent_types.iter().zip(elements.iter()) {
            self.check_parent_type(name, entity, parent_type, element)?;
        }
        self.filtt(name, caps, entity_type, command)
    }

    /// Lean `typeOfRemoveEntity`.
    fn remove_entity<'c>(
        &self,
        command: &'c Command,
        uid: &'c Expr,
        caps: &CapabilitySet<'c>,
    ) -> Checked<CapabilitySet<'c>> {
        let name = CommandName::RemoveEntity;
        let uid_type = self.type_of(name, caps, uid)?;
        let entity_type = expect_entity_type(name, uid_type, uid)?;
        self.entity_schema(name, &entity_type, uid)?;
        self.filtt(name, caps, entity_type, command)
    }

    /// Lean `typeOf expr caps env`, without the capabilities it produces.
    fn type_of(&self, name: CommandName, caps: &CapabilitySet<'_>, expr: &Expr) -> Checked<Type> {
        let mut cedar_errors = Vec::new();
        // Cedar's typechecker exposes only `expect_type`, which fails on
        // types that are not subtypes of the expected one. Every record type
        // is a subtype of the open empty record type, so typing the record
        // `{value: expr}` against it gives the type of `expr`, whatever it is.
        let wrapper = Expr::record_arc(Arc::new(BTreeMap::from([(
            SmolStr::new_static(WRAPPED),
            expr.clone(),
        )])));
        let answer = self.typechecker.expect_type(
            caps,
            &wrapper,
            Type::record_with_attributes(None, OpenTag::OpenAttributes),
            &mut cedar_errors,
            |_| None,
        );
        let typed = match answer {
            TypecheckAnswer::TypecheckSuccess { expr_type, .. } => Some((expr_type, true)),
            TypecheckAnswer::TypecheckFail { expr_recovery_type } => {
                Some((expr_recovery_type, false))
            }
            _ => None,
        };
        let mut errors = match &typed {
            Some((typed, _)) => self.undeclared_entities(name, typed),
            None => Vec::new(),
        };
        errors.extend(
            cedar_errors
                .into_iter()
                .map(|error| StrobilusTypeError::Cedar {
                    command: name,
                    error: Box::new(error),
                    source_loc: expr.source_loc().cloned(),
                }),
        );
        let ty = match typed {
            Some((typed, true)) => match typed.into_data() {
                Some(Type::EntityOrRecord(EntityRecordKind::Record { attrs, .. })) => {
                    attrs.get_attr(WRAPPED).map(|attr| attr.attr_type.clone())
                }
                _ => None,
            },
            _ => None,
        };
        match ty {
            Some(ty) if errors.is_empty() => Ok(ty),
            _ => {
                if errors.is_empty() {
                    errors.push(StrobilusTypeError::Untyped {
                        command: name,
                        source_loc: expr.source_loc().cloned(),
                    });
                }
                Err(errors)
            }
        }
    }

    /// The capabilities that hold when `condition`, a boolean expression,
    /// is true: the ε of Lean `typeOf condition caps env`.
    fn condition_capabilities<'c>(
        &self,
        caps: &CapabilitySet<'c>,
        condition: &'c Expr,
    ) -> CapabilitySet<'c> {
        match self.typechecker.expect_type(
            caps,
            condition,
            Type::primitive_boolean(),
            &mut Vec::new(),
            |_| None,
        ) {
            TypecheckAnswer::TypecheckSuccess {
                expr_capability, ..
            } => expr_capability,
            _ => CapabilitySet::new(),
        }
    }

    /// The entity literals that Lean `typeOfLit` rejects
    /// (`env.ets.isValidEntityUID uid || env.acts.contains uid` is false)
    /// among those that Cedar's typechecker visited, given its annotated
    /// expression `typed`. Like Lean, Cedar does not type what `false && _`,
    /// `true || _` and an `if` on a constant condition skip.
    ///
    /// Cedar's typechecker leaves these literals to other validation passes:
    /// it fails without an error on undeclared entity types and actions, and
    /// accepts undeclared values of enumerated entity types.
    fn undeclared_entities<T>(
        &self,
        name: CommandName,
        typed: &Expr<T>,
    ) -> Vec<StrobilusTypeError> {
        typed
            .subexpressions()
            .filter_map(|e| match e.expr_kind() {
                ExprKind::Lit(Literal::EntityUID(uid)) if !self.is_declared(uid) => {
                    Some(StrobilusTypeError::UndeclaredEntity {
                        command: name,
                        uid: Box::new(uid.as_ref().clone()),
                        source_loc: e.source_loc().cloned(),
                    })
                }
                _ => None,
            })
            .collect()
    }

    fn is_declared(&self, uid: &EntityUID) -> bool {
        self.schema.get_action_id(uid).is_some()
            || match self.schema.get_entity_type(uid.entity_type()) {
                Some(ValidatorEntityType {
                    kind: ValidatorEntityTypeKind::Enum(values),
                    ..
                }) => {
                    let eid: &str = uid.eid().as_ref();
                    values.iter().any(|value| value == eid)
                }
                Some(_) => true,
                None => false,
            }
    }

    /// Lean `getSchemaRecord` and `getEntrySchema`, which fail on the same
    /// entity types.
    fn entity_schema(
        &self,
        name: CommandName,
        entity_type: &EntityType,
        uid: &Expr,
    ) -> Checked<&'s ValidatorEntityType> {
        self.schema.get_entity_type(entity_type).ok_or_else(|| {
            vec![StrobilusTypeError::UnknownEntityType {
                command: name,
                entity_type: Box::new(entity_type.clone()),
                source_loc: uid.source_loc().cloned(),
            }]
        })
    }

    /// Lean `entry.ancestors.contains parent_type`. Cedar's schema keeps the
    /// ancestor relation transitively closed. Lean gives enumerated entity
    /// types no ancestors.
    fn check_parent_type(
        &self,
        name: CommandName,
        entity: &ValidatorEntityType,
        parent_type: &EntityType,
        parent: &Expr,
    ) -> Checked<()> {
        let allowed = matches!(entity.kind, ValidatorEntityTypeKind::Standard(_))
            && self
                .schema
                .get_entity_type(parent_type)
                .is_some_and(|parent| parent.has_descendant_entity_type(entity.name()));
        if allowed {
            Ok(())
        } else {
            Err(vec![StrobilusTypeError::InvalidParentType {
                command: name,
                entity_type: Box::new(entity.name().clone()),
                parent_type: Box::new(parent_type.clone()),
                source_loc: parent.source_loc().cloned(),
            }])
        }
    }

    /// Lean `filtₜ`, which fails if a capability expression does not
    /// typecheck.
    fn filtt<'c>(
        &self,
        name: CommandName,
        caps: &CapabilitySet<'c>,
        entity_type: EntityType,
        command: &Command,
    ) -> Checked<CapabilitySet<'c>> {
        caps.filtt(&self.typechecker, &entity_type).ok_or_else(|| {
            vec![StrobilusTypeError::CapabilityFilter {
                command: name,
                entity_type: Box::new(entity_type),
                source_loc: command.source_loc().cloned(),
            }]
        })
    }
}

/// Lean `expectEntityType`. Lean has no union of entity types, which Cedar
/// produces only in permissive mode.
fn expect_entity_type(name: CommandName, ty: Type, expr: &Expr) -> Checked<EntityType> {
    match ty {
        Type::EntityOrRecord(EntityRecordKind::Entity(ref lub)) => match lub.get_single_entity() {
            Some(entity_type) => Ok(entity_type.clone()),
            None => Err(expected_entity(name, ty, expr)),
        },
        Type::EntityOrRecord(EntityRecordKind::ActionEntity { name, .. }) => Ok(name),
        ty => Err(expected_entity(name, ty, expr)),
    }
}

fn expected_entity(name: CommandName, actual: Type, expr: &Expr) -> Vec<StrobilusTypeError> {
    vec![StrobilusTypeError::ExpectedEntity {
        command: name,
        actual: Box::new(actual),
        source_loc: expr.source_loc().cloned(),
    }]
}

/// Lean `getAttrRecord`.
fn attribute<'e>(
    name: CommandName,
    entity: &'e ValidatorEntityType,
    entity_type: &EntityType,
    attr: &str,
    source_loc: Option<&Loc>,
) -> Checked<&'e AttributeType> {
    entity.attr(attr).ok_or_else(|| {
        vec![StrobilusTypeError::UnknownAttribute {
            command: name,
            entity_type: Box::new(entity_type.clone()),
            attr: attr.into(),
            source_loc: source_loc.cloned(),
        }]
    })
}

/// Lean `validateAttrs`: `validateAttrs₁` then `validateAttrs₂`, each in
/// attribute order.
fn validate_attrs(
    record: &Attributes,
    entity_type: &EntityType,
    entity: &ValidatorEntityType,
    source_loc: Option<&Loc>,
) -> Checked<()> {
    let name = CommandName::UpdateEntity;
    for (attr, actual) in record.iter() {
        let expected = attribute(name, entity, entity_type, attr, source_loc)?;
        // Lean compares qualified types with `≠`: the types must be equal,
        // and so must the qualifiers.
        if expected.attr_type != actual.attr_type {
            return Err(vec![StrobilusTypeError::AttributeTypeMismatch {
                command: name,
                entity_type: Box::new(entity_type.clone()),
                attr: attr.clone(),
                expected: Box::new(expected.attr_type.clone()),
                actual: Box::new(actual.attr_type.clone()),
                source_loc: source_loc.cloned(),
            }]);
        }
        if expected.is_required != actual.is_required {
            return Err(vec![StrobilusTypeError::AttributeOptionalityMismatch {
                entity_type: Box::new(entity_type.clone()),
                attr: attr.clone(),
                required_in_schema: expected.is_required,
                source_loc: source_loc.cloned(),
            }]);
        }
    }
    for (attr, expected) in entity.attributes().iter() {
        if expected.is_required && record.get_attr(attr).is_none() {
            return Err(vec![StrobilusTypeError::MissingRequiredAttribute {
                entity_type: Box::new(entity_type.clone()),
                attr: attr.clone(),
                source_loc: source_loc.cloned(),
            }]);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConditionType {
    True,
    False,
    Bool,
}

/// What a condition was typed as in every request environment where it was
/// typechecked.
struct ConditionSummary {
    always_true: bool,
    always_false: bool,
    source_loc: Option<Loc>,
}

#[derive(Default)]
struct Diagnostics {
    errors: Vec<StrobilusTypeError>,
    // Keyed by address: commands have no identity of their own, and they
    // outlive the validation.
    conditions: HashMap<*const Command, ConditionSummary>,
}

impl Diagnostics {
    fn condition(&mut self, command: &Command, condition: &Expr, ty: ConditionType) {
        let summary = self
            .conditions
            .entry(ptr::from_ref(command))
            .or_insert_with(|| ConditionSummary {
                always_true: true,
                always_false: true,
                source_loc: condition.source_loc().cloned(),
            });
        summary.always_true &= ty == ConditionType::True;
        summary.always_false &= ty == ConditionType::False;
    }

    fn into_result(self) -> StrobilusValidationResult {
        let warnings = self
            .conditions
            .into_values()
            .filter_map(|summary| {
                if summary.always_true {
                    Some(StrobilusTypeWarning::ConditionAlwaysTrue {
                        source_loc: summary.source_loc,
                    })
                } else if summary.always_false {
                    Some(StrobilusTypeWarning::ConditionAlwaysFalse {
                        source_loc: summary.source_loc,
                    })
                } else {
                    None
                }
            })
            .collect();
        StrobilusValidationResult::new(self.errors, warnings)
    }
}

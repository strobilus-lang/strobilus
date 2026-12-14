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

use crate::{
    ast::{CommandSet, command::CommandKind},
    entities::{BasicEntityStore, EntityStore},
    interpreter::{ExecutionError, Interpreter},
};
use cedar_policy_core::{
    ast::{Context, PolicySet, Request, RequestSchemaAllPass},
    authorizer::Decision,
    entities::Entities,
    extensions::Extensions,
    parser::err::ParseErrors,
};
use thiserror::Error;

use std::{collections::HashMap, str::FromStr, sync::Arc};

use cedar_policy_core::{
    ast::{Annotations, AnyId, PolicyID},
    authorizer::Authorizer as CedarAuthorizer,
};

#[cfg(feature = "concurrent")]
mod optimistic;
#[cfg(feature = "concurrent")]
mod pessimistic;
#[cfg(test)]
mod tests;

#[cfg(feature = "concurrent")]
pub use optimistic::OptimisticAuthorizer;
#[cfg(feature = "concurrent")]
pub use pessimistic::PessimisticAuthorizer;

const STROBILUS_ID: &str = "strobilus_id";

/// A Cedar authorizer that runs an obligation after each decision and keeps
/// the entity store it updates.
#[derive(Debug, Clone)]
pub struct Authorizer {
    engine: PolicyEngine,
    interpreter: Interpreter,
    store: BasicEntityStore,
}

impl Authorizer {
    pub fn new(policies: PolicySet, commands: CommandSet, entities: Entities) -> Self {
        Self {
            engine: PolicyEngine::new(policies),
            interpreter: Interpreter::new(commands),
            store: BasicEntityStore::new(entities),
        }
    }

    /// The current entity store.
    pub fn entities(&self) -> &Entities {
        self.store.entities()
    }

    /// Consume the authorizer and return its entity store.
    pub fn into_entities(self) -> Entities {
        self.store.into_entities()
    }

    // TODO: Refactor this function to a struct standalone
    //       that can be used in the interpreter.
    pub fn request(
        principal: &str,
        action: &str,
        resource: &str,
    ) -> Result<Request, Box<ParseErrors>> {
        let principal_entity = (principal.parse()?, None);
        let action_entity = (action.parse()?, None);
        let resource_entity = (resource.parse()?, None);

        let Ok(request) = Request::new::<RequestSchemaAllPass>(
            principal_entity,
            action_entity,
            resource_entity,
            Context::empty(),
            None,
            Extensions::none(),
        );
        Ok(request)
    }

    /// Answers `request` with Cedar's decision and runs the obligation for
    /// that decision (Lean `isAuthorizedStrobilus`).
    ///
    /// The obligation runs on a copy of the store, which replaces the store
    /// only if the obligation succeeds.
    ///
    /// # Errors
    /// If the obligation fails, the store is left as it was before the
    /// request and the error carries Cedar's decision. A policy enforcement
    /// point must not grant access on error.
    pub fn is_authorized(&mut self, request: &Request) -> Result<Decision, ObligationError> {
        let result = self.engine.evaluate(request, self.store.entities());
        // Only `OptimisticAuthorizer` uses read sets, on its own copies of
        // the store; without this the read set would keep every UID ever
        // looked up.
        #[cfg(feature = "concurrent")]
        self.store.entities().empty_read_set();
        let decision = result.decision;
        // `skip` (also the default for an omitted `on allow` or `on deny`)
        // leaves the store as it is: no need to copy it.
        if let CommandKind::Skip = self.interpreter.obligation(decision).inner_kind() {
            return Ok(decision);
        }
        match self
            .interpreter
            .execute(request, &result, self.store.clone())
        {
            Ok(store) => {
                self.store = store;
                Ok(decision)
            }
            Err(error) => Err(ObligationError { decision, error }),
        }
    }
}

/// Error returned by [`Authorizer::is_authorized`] when the obligation fails.
///
/// The entity store is left as it was before the request. Cedar's decision
/// is kept, as Lean's `isAuthorizedStrobilus` returns it next to the result
/// of the obligation, but a policy enforcement point must not grant access
/// on this error.
#[derive(Debug, Error)]
#[error("the `{}` obligation failed: {error}", obligation_name(.decision))]
pub struct ObligationError {
    decision: Decision,
    error: ExecutionError,
}

impl ObligationError {
    /// Cedar's decision, which selected the obligation that failed.
    pub fn decision(&self) -> Decision {
        self.decision
    }

    /// The error raised by the obligation.
    pub fn error(&self) -> &ExecutionError {
        &self.error
    }

    /// Consume the error and return the error raised by the obligation.
    pub fn into_error(self) -> ExecutionError {
        self.error
    }
}

fn obligation_name(decision: &Decision) -> &'static str {
    match decision {
        Decision::Allow => "on allow",
        Decision::Deny => "on deny",
    }
}

#[derive(Debug, Clone)]
pub struct PolicyEngine {
    engine: CedarAuthorizer,
    policy_set: PolicySet,
}

#[derive(Debug, Clone)]
pub struct EvaluationResult {
    pub decision: Decision,
    pub satisfied_permits: Vec<String>,
    pub false_permits: Vec<String>,
    pub satisfied_forbids: Vec<String>,
    pub false_forbids: Vec<String>,
}

fn filter_ids<T, F>(annotations: HashMap<PolicyID, T>, get_ann: F) -> Vec<String>
where
    F: Fn(&T) -> &Arc<Annotations>,
{
    let key = AnyId::from_str(STROBILUS_ID).expect("Can't convert 'id' key");
    annotations
        .values()
        .filter_map(|v| get_ann(v).get(&key))
        .map(|a| a.val.to_string())
        .collect()
}

impl PolicyEngine {
    pub fn new(policy_set: PolicySet) -> Self {
        let engine = CedarAuthorizer::new();
        Self { engine, policy_set }
    }

    pub fn evaluate(&self, request: &Request, entities: &Entities) -> EvaluationResult {
        let partial = self
            .engine
            .is_authorized_core(request.clone(), &self.policy_set, entities);

        let decision = partial.clone().concretize().decision;

        let satisfied_permits = filter_ids(partial.satisfied_permits, |v| v);
        let false_permits = filter_ids(partial.false_permits, |v| &v.1);
        let satisfied_forbids = filter_ids(partial.satisfied_forbids, |v| v);
        let false_forbids = filter_ids(partial.false_forbids, |v| &v.1);

        EvaluationResult {
            decision,
            satisfied_permits,
            false_permits,
            satisfied_forbids,
            false_forbids,
        }
    }
}

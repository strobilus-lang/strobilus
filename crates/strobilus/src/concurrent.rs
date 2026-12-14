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

//! Authorizers that answer requests from several threads at once (feature
//! `concurrent`).

use strobilus_core::authorizer;

use crate::{CommandSet, Decision, Entities, ObligationError, PolicySet, Request, entities_errors};

/// A [`StrobilusAuthorizer`](crate::StrobilusAuthorizer) for several threads
/// that runs each request as an optimistic transaction: requests run in
/// parallel on snapshots of the entity store and are validated when they
/// commit.
///
/// Every request behaves as if
/// [`StrobilusAuthorizer::is_authorized`](crate::StrobilusAuthorizer::is_authorized)
/// had run it alone, in a single order of all requests that is consistent
/// with real time. A request that keeps conflicting with others is retried
/// a bounded number of times and then runs alone, so no request starves.
/// See [`strobilus_core::authorizer::OptimisticAuthorizer`] for the design
/// and its guarantees.
///
/// Share it between threads by reference, for instance with
/// [`std::thread::scope`] or an [`Arc`](std::sync::Arc).
///
/// # Examples
///
/// ```
/// use std::{str::FromStr, thread};
/// use strobilus::{
///     Context, Decision, Entities, EntityUid, OptimisticAuthorizer, PolicySet, Request,
///     parse_obligations,
/// };
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let policies = PolicySet::from_str("permit(principal, action, resource);")?;
/// let entities = Entities::from_json_str(
///     r#"[{"uid": {"type": "User", "id": "alice"}, "attrs": {"visits": 0}, "parents": []}]"#,
///     None,
/// )?;
/// let obligations = parse_obligations(
///     r#"on allow { updateAttribute(principal, "visits", principal.visits + 1); }"#,
/// )?;
/// let authorizer = OptimisticAuthorizer::new(policies, obligations, entities);
///
/// let request = Request::new(
///     EntityUid::from_str(r#"User::"alice""#)?,
///     EntityUid::from_str(r#"Action::"view""#)?,
///     EntityUid::from_str(r#"Page::"home""#)?,
///     Context::empty(),
///     None,
/// )?;
///
/// thread::scope(|scope| {
///     for _ in 0..4 {
///         scope.spawn(|| {
///             for _ in 0..10 {
///                 let decision = authorizer.is_authorized(request.clone());
///                 assert_eq!(decision.expect("the obligation succeeds"), Decision::Allow);
///             }
///         });
///     }
/// });
///
/// // No visit is lost.
/// assert_eq!(authorizer.to_json_value()?[0]["attrs"]["visits"], 40);
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct OptimisticAuthorizer(authorizer::OptimisticAuthorizer);

impl OptimisticAuthorizer {
    /// The number of optimistic attempts of a request before it runs alone,
    /// unless changed with [`with_max_attempts`](Self::with_max_attempts).
    pub const DEFAULT_MAX_ATTEMPTS: usize = authorizer::OptimisticAuthorizer::DEFAULT_MAX_ATTEMPTS;

    pub fn new(policies: PolicySet, commands: CommandSet, entities: Entities) -> Self {
        Self(authorizer::OptimisticAuthorizer::new(
            policies.ast,
            commands,
            entities.0,
        ))
    }

    /// Sets the number of optimistic attempts of a request before it runs
    /// alone; with 0, requests always run alone.
    pub fn with_max_attempts(self, max_attempts: usize) -> Self {
        Self(self.0.with_max_attempts(max_attempts))
    }

    /// A copy of the current entity store.
    pub fn entities(&self) -> Entities {
        Entities(self.0.entities())
    }

    /// Consume the authorizer and return its entity store.
    pub fn into_entities(self) -> Entities {
        Entities(self.0.into_entities())
    }

    /// Dump the current entity store into an in-memory JSON object, as
    /// [`StrobilusAuthorizer::to_json_value`](crate::StrobilusAuthorizer::to_json_value)
    /// does.
    pub fn to_json_value(&self) -> Result<serde_json::Value, Box<entities_errors::EntitiesError>> {
        self.0.entities().to_json_value().map_err(Box::new)
    }

    /// Answers `request` with Cedar's decision, then runs the `on allow` or
    /// `on deny` obligation for that decision on the entity store, as
    /// [`StrobilusAuthorizer::is_authorized`](crate::StrobilusAuthorizer::is_authorized)
    /// does.
    ///
    /// # Errors
    ///
    /// Returns an [`ObligationError`] if the obligation fails. The entity
    /// store is then left as it was before the request, and
    /// [`ObligationError::decision`] still gives Cedar's decision. A policy
    /// enforcement point must not grant access when this method returns
    /// `Err`.
    pub fn is_authorized(&self, request: Request) -> Result<Decision, ObligationError> {
        self.0.is_authorized(&request.0)
    }
}

/// A [`StrobilusAuthorizer`](crate::StrobilusAuthorizer) for several threads
/// that answers one request at a time: each request holds the write lock of
/// an [`RwLock`](std::sync::RwLock) around the entity store while it runs.
///
/// This is the baseline for [`OptimisticAuthorizer`]. Share it between
/// threads by reference, for instance with [`std::thread::scope`] or an
/// [`Arc`](std::sync::Arc).
#[derive(Debug)]
pub struct PessimisticAuthorizer(authorizer::PessimisticAuthorizer);

impl PessimisticAuthorizer {
    pub fn new(policies: PolicySet, commands: CommandSet, entities: Entities) -> Self {
        Self(authorizer::PessimisticAuthorizer::new(
            policies.ast,
            commands,
            entities.0,
        ))
    }

    /// A copy of the current entity store.
    pub fn entities(&self) -> Entities {
        Entities(self.0.entities())
    }

    /// Consume the authorizer and return its entity store.
    pub fn into_entities(self) -> Entities {
        Entities(self.0.into_entities())
    }

    /// Dump the current entity store into an in-memory JSON object, as
    /// [`StrobilusAuthorizer::to_json_value`](crate::StrobilusAuthorizer::to_json_value)
    /// does.
    pub fn to_json_value(&self) -> Result<serde_json::Value, Box<entities_errors::EntitiesError>> {
        self.0.entities().to_json_value().map_err(Box::new)
    }

    /// Runs
    /// [`StrobilusAuthorizer::is_authorized`](crate::StrobilusAuthorizer::is_authorized)
    /// with the write lock held.
    ///
    /// # Errors
    ///
    /// Returns an [`ObligationError`] if the obligation fails, see
    /// [`OptimisticAuthorizer::is_authorized`].
    pub fn is_authorized(&self, request: Request) -> Result<Decision, ObligationError> {
        self.0.is_authorized(&request.0)
    }
}

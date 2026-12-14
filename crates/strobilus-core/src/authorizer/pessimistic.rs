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

use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use cedar_policy_core::{
    ast::{PolicySet, Request},
    authorizer::Decision,
    entities::Entities,
};

use super::{Authorizer, ObligationError};
use crate::ast::CommandSet;

/// An [`Authorizer`] that answers requests from several threads, one at a
/// time.
///
/// Every request holds the write lock of an [`RwLock`] around an
/// [`Authorizer`] while it runs, so requests are serialized in the order in
/// which they take the lock and behave exactly as with [`Authorizer`]. Only
/// [`entities`](Self::entities) takes the read lock. This is the baseline
/// for [`OptimisticAuthorizer`](super::OptimisticAuthorizer), which runs
/// requests in parallel.
///
/// Share it between threads by reference, for instance with
/// [`std::thread::scope`] or an [`Arc`](std::sync::Arc).
#[derive(Debug)]
pub struct PessimisticAuthorizer {
    authorizer: RwLock<Authorizer>,
}

impl PessimisticAuthorizer {
    pub fn new(policies: PolicySet, commands: CommandSet, entities: Entities) -> Self {
        Self {
            authorizer: RwLock::new(Authorizer::new(policies, commands, entities)),
        }
    }

    /// A copy of the current entity store.
    pub fn entities(&self) -> Entities {
        self.read().entities().clone()
    }

    /// Consume the authorizer and return its entity store.
    pub fn into_entities(self) -> Entities {
        self.authorizer
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .into_entities()
    }

    /// Runs [`Authorizer::is_authorized`] with the write lock held.
    ///
    /// # Errors
    /// If the obligation fails, the store is left as it was before the
    /// request and the error carries Cedar's decision. A policy enforcement
    /// point must not grant access on error.
    pub fn is_authorized(&self, request: &Request) -> Result<Decision, ObligationError> {
        self.write().is_authorized(request)
    }

    // `Authorizer::is_authorized` replaces its store only once the
    // obligation has succeeded, so a panic while the lock is held leaves the
    // previous store in place and the poisoned lock is safe to keep using.
    fn read(&self) -> RwLockReadGuard<'_, Authorizer> {
        self.authorizer
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Authorizer> {
        self.authorizer
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

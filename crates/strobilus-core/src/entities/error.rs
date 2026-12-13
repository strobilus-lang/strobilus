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

use cedar_policy_core::{ast::EntityUID, entities::err::EntitiesError};
use thiserror::Error;

use crate::DisplayChain;

/// Error returned by the [`EntityStore`](super::EntityStore) operations.
///
/// Large payloads are boxed to keep `Result`s small.
#[derive(Debug, Error)]
pub enum EntityStoreError {
    /// The target entity is not in the store. Lean: `entityDoesNotExist`,
    /// raised by `findOrErr` in `UpdateAttribute`, `RemoveAttribute`,
    /// `AddParent` and `RemoveParent`.
    #[error("entity `{0}` does not exist")]
    EntityDoesNotExist(Box<EntityUID>),

    /// Cedar rejected the updated store. Without a schema this happens when
    /// recomputing the transitive closure finds a cycle in the entity
    /// hierarchy. No Lean counterpart: Lean edits the ancestor set directly
    /// and neither recomputes the transitive closure nor checks for cycles.
    #[error("the entity store rejected the update: {}", DisplayChain(.0))]
    Entities(Box<EntitiesError>),
}

impl From<EntitiesError> for EntityStoreError {
    fn from(error: EntitiesError) -> Self {
        Self::Entities(Box::new(error))
    }
}

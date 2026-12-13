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

use std::{
    collections::{BTreeMap, HashSet},
    iter,
    sync::Arc,
};

use cedar_policy_core::{
    ast::{Entity, EntityUID, PartialValue, Value},
    entities::{Dereference, Entities, NoEntitiesSchema, TCComputation},
    extensions::Extensions,
};

use smol_str::SmolStr;

use crate::entities::{builder::EntityBuilder, error::EntityStoreError};

/// The store operations behind the basic commands. Each one mirrors the
/// function of the same name in Lean `Strobilus/Command/BasicCommand.lean`.
///
/// Operations take the store by value and return the updated store, like
/// Lean's `Entities → Result Entities`. On error the store is consumed, so a
/// caller that needs the previous state must keep a copy; this is how
/// [`Authorizer`](crate::authorizer::Authorizer) makes obligations
/// transactional.
///
/// Unlike Lean, implementations keep Cedar's invariant that the ancestor
/// relation is transitively closed: hierarchy updates recompute the closure
/// and fail if they would create a cycle.
///
/// Attribute values are `Value`s for now; templates may later need
/// `PartialValue`s, as in Cedar's `Entities`.
pub trait EntityStore: Sized {
    /// The current entities, as seen by Cedar expressions.
    fn entities(&self) -> &Entities;

    /// Add `parent` to the parents of `uid`.
    ///
    /// # Errors
    /// [`EntityStoreError::EntityDoesNotExist`] if `uid` is not in the store.
    fn add_parent(self, uid: &EntityUID, parent: EntityUID) -> Result<Self, EntityStoreError>;

    /// Remove `parent` from the parents of `uid`; a no-op if it is not one.
    ///
    /// # Errors
    /// [`EntityStoreError::EntityDoesNotExist`] if `uid` is not in the store.
    fn remove_parent(self, uid: &EntityUID, parent: &EntityUID) -> Result<Self, EntityStoreError>;

    /// Create the entity `uid`, or replace it if it exists.
    fn update_entity(
        self,
        uid: EntityUID,
        attrs: BTreeMap<SmolStr, PartialValue>,
        parents: HashSet<EntityUID>,
        tags: BTreeMap<SmolStr, PartialValue>,
    ) -> Result<Self, EntityStoreError>;

    /// Remove the entity `uid`; a no-op if it is not in the store.
    fn remove_entity(self, uid: &EntityUID) -> Result<Self, EntityStoreError>;

    /// Set the attribute `key` of `uid` to `value`, adding it if missing.
    ///
    /// # Errors
    /// [`EntityStoreError::EntityDoesNotExist`] if `uid` is not in the store.
    fn update_attribute(
        self,
        uid: &EntityUID,
        key: SmolStr,
        value: Value,
    ) -> Result<Self, EntityStoreError>;

    /// Remove the attribute `key` of `uid`; a no-op if it is not set.
    ///
    /// # Errors
    /// [`EntityStoreError::EntityDoesNotExist`] if `uid` is not in the store.
    fn remove_attribute(self, uid: &EntityUID, key: &str) -> Result<Self, EntityStoreError>;

    /// Consume the store and produce Cedar’s `Entities`.
    fn into_entities(self) -> Entities;
}

/// An [`EntityStore`] over Cedar's [`Entities`].
#[derive(Debug, Default, Clone)]
pub struct BasicEntityStore {
    inner: Entities,
}

impl BasicEntityStore {
    pub fn new(entities: Entities) -> Self {
        Self { inner: entities }
    }

    /// Lean `findOrErr uid entityDoesNotExist`.
    fn find(&self, uid: &EntityUID) -> Result<&Entity, EntityStoreError> {
        match self.inner.entity(uid) {
            Dereference::Data(entity) => Ok(entity),
            _ => Err(EntityStoreError::EntityDoesNotExist(Box::new(uid.clone()))),
        }
    }

    fn upsert(self, entity: Entity) -> Result<Self, EntityStoreError> {
        let inner = self.inner.upsert_entities(
            iter::once(Arc::new(entity)),
            None::<&NoEntitiesSchema>,
            TCComputation::ComputeNow,
            Extensions::none(),
        )?;
        Ok(Self { inner })
    }
}

impl EntityStore for BasicEntityStore {
    fn entities(&self) -> &Entities {
        &self.inner
    }

    fn add_parent(self, uid: &EntityUID, parent: EntityUID) -> Result<Self, EntityStoreError> {
        let mut entity = self.find(uid)?.clone();
        entity.add_parent(parent);
        self.upsert(entity)
    }

    fn remove_parent(self, uid: &EntityUID, parent: &EntityUID) -> Result<Self, EntityStoreError> {
        let mut entity = self.find(uid)?.clone();
        entity.remove_parent(parent);
        self.upsert(entity)
    }

    fn update_entity(
        self,
        uid: EntityUID,
        attrs: BTreeMap<SmolStr, PartialValue>,
        parents: HashSet<EntityUID>,
        tags: BTreeMap<SmolStr, PartialValue>,
    ) -> Result<Self, EntityStoreError> {
        let mut builder = EntityBuilder::new(uid);
        builder
            .with_attrs(attrs)
            .with_parents(parents)
            .with_tags(tags);
        self.upsert(builder.build())
    }

    fn remove_entity(self, uid: &EntityUID) -> Result<Self, EntityStoreError> {
        if self.find(uid).is_err() {
            return Ok(self);
        }
        let inner = self
            .inner
            .remove_entities(iter::once(uid.clone()), TCComputation::ComputeNow)?;
        Ok(Self { inner })
    }

    fn update_attribute(
        self,
        uid: &EntityUID,
        key: SmolStr,
        value: Value,
    ) -> Result<Self, EntityStoreError> {
        let mut builder = EntityBuilder::from_entity_ref(self.find(uid)?);
        builder.add_attr(key, PartialValue::from(value));
        self.upsert(builder.build())
    }

    fn remove_attribute(self, uid: &EntityUID, key: &str) -> Result<Self, EntityStoreError> {
        let mut builder = EntityBuilder::from_entity_ref(self.find(uid)?);
        builder.remove_attr(key);
        self.upsert(builder.build())
    }

    fn into_entities(self) -> Entities {
        self.inner
    }
}

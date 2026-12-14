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

//! The working copy of an optimistic transaction: an [`EntityStore`] that
//! records what an obligation reads and writes, so that the obligation can be
//! validated against and replayed on a newer store.

use std::collections::{BTreeMap, HashSet};

use cedar_policy_core::{
    ast::{EntityUID, PartialValue, Value},
    entities::{Dereference, Entities},
};
use smol_str::SmolStr;

use super::{BasicEntityStore, EntityStore, EntityStoreError};

#[cfg(test)]
mod tests;

/// A call to one of the [`EntityStore`] operations, with its arguments.
#[derive(Debug)]
pub(crate) enum StoreOp {
    AddParent {
        uid: EntityUID,
        parent: EntityUID,
    },
    RemoveParent {
        uid: EntityUID,
        parent: EntityUID,
    },
    UpdateEntity {
        uid: EntityUID,
        attrs: BTreeMap<SmolStr, PartialValue>,
        parents: HashSet<EntityUID>,
    },
    RemoveEntity {
        uid: EntityUID,
    },
    UpdateAttribute {
        uid: EntityUID,
        key: SmolStr,
        value: Value,
    },
    RemoveAttribute {
        uid: EntityUID,
        key: SmolStr,
    },
}

impl StoreOp {
    /// Runs the operation on `store`, and adds to `written` every entity
    /// whose own data (existence, attributes, tags or parents) it may change.
    ///
    /// # Errors
    /// The error of the [`EntityStore`] operation.
    pub(crate) fn apply(
        &self,
        store: BasicEntityStore,
        written: &mut HashSet<EntityUID>,
    ) -> Result<BasicEntityStore, EntityStoreError> {
        match self {
            Self::AddParent { uid, parent } => {
                written.insert(uid.clone());
                store.add_parent(uid, parent.clone())
            }
            Self::RemoveParent { uid, parent } => {
                written.insert(uid.clone());
                store.remove_parent(uid, parent)
            }
            Self::UpdateEntity {
                uid,
                attrs,
                parents,
            } => {
                written.insert(uid.clone());
                store.update_entity(uid.clone(), attrs.clone(), parents.clone())
            }
            Self::RemoveEntity { uid } => {
                // Cedar also removes `uid` from the parents of its children.
                written.extend(
                    store
                        .entities()
                        .iter()
                        .filter(|entity| entity.is_child_of(uid))
                        .map(|entity| entity.uid().clone()),
                );
                written.insert(uid.clone());
                store.remove_entity(uid)
            }
            Self::UpdateAttribute { uid, key, value } => {
                written.insert(uid.clone());
                store.update_attribute(uid, key.clone(), value.clone())
            }
            Self::RemoveAttribute { uid, key } => {
                written.insert(uid.clone());
                store.remove_attribute(uid, key)
            }
        }
    }
}

/// What a request read and wrote on its working copy of the store.
#[derive(Debug)]
pub(crate) struct Transaction {
    /// The working copy after the obligation.
    pub(crate) store: BasicEntityStore,
    /// The entities whose data the request may depend on, see
    /// [`RecordingStore`].
    pub(crate) read_set: HashSet<EntityUID>,
    /// The store operations of the request, in order, including those that
    /// add and remove the `Justification` entities.
    pub(crate) ops: Vec<StoreOp>,
    /// The entities whose own data `ops` may have changed on the working
    /// copy, see [`StoreOp::apply`].
    pub(crate) written: HashSet<EntityUID>,
}

/// An [`EntityStore`] over a working copy that records the operations and
/// the read set of a transaction.
///
/// The read set contains every UID looked up through
/// [`Entities::entity`], by Cedar's evaluator or by a store operation on its
/// target, together with the ancestors of that entity when it was looked up
/// (for the target of an operation, right after the operation). The
/// ancestors are needed because an `in` test reads the ancestors of an
/// entity, which Cedar derives from the parents of other entities: a commit
/// that changes the parents of an ancestor changes what the test returns
/// without changing the entity that was looked up.
///
/// Lookups made before the `RecordingStore` was created are all recorded.
/// Lookups made afterwards of a `local` UID (see [`new`](Self::new)) are
/// not: the transaction writes those entities before it reads them, so
/// their data comes from the transaction itself.
#[derive(Debug)]
pub(crate) struct RecordingStore {
    store: BasicEntityStore,
    local: HashSet<EntityUID>,
    read_set: HashSet<EntityUID>,
    ops: Vec<StoreOp>,
    written: HashSet<EntityUID>,
}

impl RecordingStore {
    /// Starts recording on `store`. The caller guarantees that the
    /// transaction writes the `local` entities before it reads them.
    pub(crate) fn new(store: BasicEntityStore, local: impl IntoIterator<Item = EntityUID>) -> Self {
        let mut recording = Self {
            store,
            local: HashSet::new(),
            read_set: HashSet::new(),
            ops: Vec::new(),
            written: HashSet::new(),
        };
        recording.record_reads();
        recording.local = local.into_iter().collect();
        recording
    }

    /// Ends the recording.
    pub(crate) fn finish(mut self) -> Transaction {
        self.record_reads();
        Transaction {
            store: self.store,
            read_set: self.read_set,
            ops: self.ops,
            written: self.written,
        }
    }

    /// Moves the lookups recorded by `Entities` since the previous call into
    /// the read set, with the current ancestors of each entity. Cedar's
    /// evaluator only reads the store between two operations, so these are
    /// the ancestors it saw. The lookup of its target by an operation is
    /// moved here after the operation ran.
    fn record_reads(&mut self) {
        let entities = self.store.entities();
        for uid in entities.extract_read_set() {
            if let Dereference::Data(entity) = entities.entity(&uid) {
                self.read_set.extend(
                    entity
                        .ancestors()
                        .filter(|ancestor| !self.local.contains(*ancestor))
                        .cloned(),
                );
            }
            if !self.local.contains(&uid) {
                self.read_set.insert(uid);
            }
        }
        // Also forgets the lookups made just above.
        entities.empty_read_set();
    }

    fn apply(mut self, op: StoreOp) -> Result<Self, EntityStoreError> {
        self.record_reads();
        self.store = op.apply(self.store, &mut self.written)?;
        self.ops.push(op);
        Ok(self)
    }
}

impl EntityStore for RecordingStore {
    fn entities(&self) -> &Entities {
        self.store.entities()
    }

    fn add_parent(self, uid: &EntityUID, parent: EntityUID) -> Result<Self, EntityStoreError> {
        self.apply(StoreOp::AddParent {
            uid: uid.clone(),
            parent,
        })
    }

    fn remove_parent(self, uid: &EntityUID, parent: &EntityUID) -> Result<Self, EntityStoreError> {
        self.apply(StoreOp::RemoveParent {
            uid: uid.clone(),
            parent: parent.clone(),
        })
    }

    fn update_entity(
        self,
        uid: EntityUID,
        attrs: BTreeMap<SmolStr, PartialValue>,
        parents: HashSet<EntityUID>,
    ) -> Result<Self, EntityStoreError> {
        self.apply(StoreOp::UpdateEntity {
            uid,
            attrs,
            parents,
        })
    }

    fn remove_entity(self, uid: &EntityUID) -> Result<Self, EntityStoreError> {
        self.apply(StoreOp::RemoveEntity { uid: uid.clone() })
    }

    fn update_attribute(
        self,
        uid: &EntityUID,
        key: SmolStr,
        value: Value,
    ) -> Result<Self, EntityStoreError> {
        self.apply(StoreOp::UpdateAttribute {
            uid: uid.clone(),
            key,
            value,
        })
    }

    fn remove_attribute(self, uid: &EntityUID, key: &str) -> Result<Self, EntityStoreError> {
        self.apply(StoreOp::RemoveAttribute {
            uid: uid.clone(),
            key: key.into(),
        })
    }

    fn into_entities(self) -> Entities {
        self.store.into_entities()
    }
}

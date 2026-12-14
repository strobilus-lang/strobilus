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

//! The committed store of the optimistic authorizer, with a version per
//! entity.

use std::collections::{HashMap, HashSet};

use cedar_policy_core::{
    ast::{Entity, EntityUID},
    entities::{Dereference, Entities},
};

use super::{BasicEntityStore, EntityStore, recording::Transaction};

/// An entity store that counts its commits and remembers, for each entity,
/// the last commit that changed it.
#[derive(Debug)]
pub(crate) struct VersionedStore {
    store: BasicEntityStore,
    /// The number of commits so far.
    version: u64,
    /// For each entity, the number of the last commit that changed its own
    /// data: existence, attributes, tags or parents. Entities that no commit
    /// changed are missing, which stands for version 0.
    versions: HashMap<EntityUID, u64>,
}

/// A copy of the store as it was after `version` commits.
#[derive(Debug)]
pub(crate) struct Snapshot {
    pub(crate) store: BasicEntityStore,
    pub(crate) version: u64,
}

/// The transaction cannot commit: a commit after its snapshot may have
/// changed what it read.
#[derive(Debug)]
pub(crate) struct Conflict;

impl VersionedStore {
    pub(crate) fn new(entities: Entities) -> Self {
        Self {
            store: BasicEntityStore::new(entities),
            version: 0,
            versions: HashMap::new(),
        }
    }

    pub(crate) fn entities(&self) -> &Entities {
        self.store.entities()
    }

    pub(crate) fn into_entities(self) -> Entities {
        self.store.into_entities()
    }

    /// A copy of the store, sharing the entities. The copy starts with an
    /// empty read set.
    pub(crate) fn snapshot(&self) -> Snapshot {
        Snapshot {
            store: self.store.clone(),
            version: self.version,
        }
    }

    /// Commits `transaction`, which ran on the snapshot taken after
    /// `snapshot` commits.
    ///
    /// The transaction conflicts if a later commit changed an entity of its
    /// read set. Otherwise it would read the same data on the current store,
    /// so it would perform the same operations: if nothing was committed
    /// since the snapshot, its working copy becomes the store; otherwise its
    /// operations are replayed on the current store.
    ///
    /// # Errors
    /// [`Conflict`] if the transaction conflicts, or if an operation fails
    /// when replayed. Validation does not rule the latter out: `updateEntity`
    /// writes its target without reading it, so a replay can still fail, for
    /// instance on a cycle that a concurrent `addParent` closed. Running the
    /// request again then reports the error if it persists.
    pub(crate) fn commit(
        &mut self,
        transaction: Transaction,
        snapshot: u64,
    ) -> Result<(), Conflict> {
        if transaction.read_set.iter().any(|uid| {
            self.versions
                .get(uid)
                .is_some_and(|&version| version > snapshot)
        }) {
            return Err(Conflict);
        }
        if self.version == snapshot {
            self.install(transaction.store, &transaction.written);
            return Ok(());
        }
        let mut written = HashSet::new();
        let mut store = self.store.clone();
        for op in &transaction.ops {
            store = op.apply(store, &mut written).map_err(|_| Conflict)?;
        }
        self.install(store, &written);
        Ok(())
    }

    /// Replaces the store with `store` as a new commit. Every entity of
    /// `written` whose own data differs between the two stores gets the new
    /// version; the caller guarantees that no other entity's own data
    /// differs.
    pub(crate) fn install(&mut self, store: BasicEntityStore, written: &HashSet<EntityUID>) {
        let version = self.version + 1;
        for uid in written {
            if !same_own_data(
                self.store.entities().entity(uid),
                store.entities().entity(uid),
            ) {
                self.versions.insert(uid.clone(), version);
            }
        }
        // Forget the lookups above and those of the replay. Nothing reads the
        // read set of the committed store (snapshots start with an empty
        // one), but it would otherwise keep growing.
        store.entities().empty_read_set();
        self.version = version;
        self.store = store;
    }
}

/// Whether an entity has the same existence, attributes, tags and parents in
/// both stores. Its ancestors are derived from parents, so they are not
/// compared.
fn same_own_data(before: Dereference<'_, Entity>, after: Dereference<'_, Entity>) -> bool {
    match (before, after) {
        (Dereference::Data(before), Dereference::Data(after)) => {
            before.attrs().eq(after.attrs())
                && before.tags().eq(after.tags())
                && before.parents().collect::<HashSet<_>>()
                    == after.parents().collect::<HashSet<_>>()
        }
        (Dereference::Data(_), _) | (_, Dereference::Data(_)) => false,
        _ => true,
    }
}

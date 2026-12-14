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

use super::{ObligationError, PolicyEngine};
use crate::{
    ast::{CommandSet, command::CommandKind},
    entities::{
        BasicEntityStore, EntityStore,
        recording::{RecordingStore, Transaction},
        versioned::VersionedStore,
    },
    interpreter::{Interpreter, justification_uids},
};

#[cfg(test)]
mod tests;

/// An [`Authorizer`](super::Authorizer) that answers requests from several
/// threads at once, running each request as an optimistic transaction.
///
/// Share it between threads by reference, for instance with
/// [`std::thread::scope`] or an [`Arc`](std::sync::Arc).
///
/// # Guarantees
///
/// Every request behaves as if [`Authorizer::is_authorized`] had run it
/// alone, on the store left by the requests before it in a single order of
/// all requests:
///
/// - it returns Cedar's decision, or an [`ObligationError`] carrying it, and
///   a request whose obligation fails leaves the store unchanged;
/// - the order is consistent with real time: each request takes effect at a
///   single point between its call and its return, its commit if it changes
///   the store and its snapshot (see below) otherwise.
///
/// In particular no update is lost: when concurrent requests decrement a
/// counter, its final value is the initial one minus the number of
/// decrements.
///
/// The `Justification::"Permits"` and `Justification::"Forbids"` entities
/// exist only while the obligation of a request runs on its working copy,
/// as with [`Authorizer`](super::Authorizer): they never reach the committed
/// store, and requests do not conflict over them.
///
/// This assumes that the ancestors of the initial entities are the
/// transitive closure of their parents, as Cedar computes it with
/// `TCComputation::ComputeNow`; the `Entities` constructors of the
/// `strobilus` crate all do. Every store operation recomputes it this way.
///
/// # Design
///
/// The committed store has a version, the number of commits, and every
/// entity has the version of the last commit that changed its own data
/// (existence, attributes, tags or parents). A request runs in attempts:
///
/// 1. **Snapshot.** Under a read lock, copy the committed store (the copy
///    shares the entities) and note its version.
/// 2. **Execution.** Cedar evaluates the request on the copy. If the
///    obligation for the decision is `skip`, the request is answered: it read
///    a committed state and changes nothing. Otherwise the obligation runs on
///    the copy with [`Interpreter::execute`], the interpreter of
///    [`Authorizer`](super::Authorizer), through a store that records the
///    operations and the *read set* of the request. If the obligation fails,
///    the request is answered with the error.
/// 3. **Validation and commit.** Under the write lock, the attempt conflicts
///    if an entity of the read set has a version newer than the snapshot.
///    Otherwise the request would read the same data on the committed
///    store, so it would perform the same operations: if nothing was
///    committed since the snapshot, the copy becomes the committed store,
///    otherwise the operations are replayed on it. The entities whose own
///    data they changed get the new version.
///
/// A conflict, or an operation that fails on replay, aborts the attempt and
/// the request starts again from the snapshot. After
/// [`max_attempts`](Self::with_max_attempts) aborted attempts the request
/// runs once more with the write lock held from the snapshot to the commit,
/// so it cannot conflict: no request starves.
///
/// The read set contains every entity that Cedar's evaluation of the
/// policies or the obligation looked up, together with the ancestors it had
/// at that point: an `in` test depends on the parents of the ancestors,
/// which can change without changing the entity that was looked up. Lookups
/// of the `Justification` entities by the obligation are not recorded: the
/// request creates them before the obligation runs, so they hold its own
/// data. Since every request also removes them, a commit leaves them as
/// they were and gives them no new version, unless the initial store
/// already contained them: the first commit then removes them, which
/// versions them and their children like any other change.
///
/// Every operation recomputes the transitive closure of the whole store, as
/// [`BasicEntityStore`] does; a replay does so under the write lock.
///
/// [`Authorizer::is_authorized`]: super::Authorizer::is_authorized
#[derive(Debug)]
pub struct OptimisticAuthorizer {
    engine: PolicyEngine,
    interpreter: Interpreter,
    state: RwLock<VersionedStore>,
    max_attempts: usize,
}

/// The result of running a request on a snapshot.
enum Outcome {
    /// The request is answered and the store stays unchanged.
    Answered(Result<Decision, ObligationError>),
    /// The request is answered with this decision once the transaction is
    /// committed.
    Commit(Decision, Transaction),
}

impl OptimisticAuthorizer {
    /// The number of optimistic attempts of a request before it runs with
    /// the write lock held, unless changed with
    /// [`with_max_attempts`](Self::with_max_attempts).
    pub const DEFAULT_MAX_ATTEMPTS: usize = 10;

    pub fn new(policies: PolicySet, commands: CommandSet, entities: Entities) -> Self {
        Self {
            engine: PolicyEngine::new(policies),
            interpreter: Interpreter::new(commands),
            state: RwLock::new(VersionedStore::new(entities)),
            max_attempts: Self::DEFAULT_MAX_ATTEMPTS,
        }
    }

    /// Sets the number of optimistic attempts of a request before it runs
    /// with the write lock held; with 0, every request holds the write lock.
    pub fn with_max_attempts(mut self, max_attempts: usize) -> Self {
        self.max_attempts = max_attempts;
        self
    }

    /// A copy of the current entity store.
    pub fn entities(&self) -> Entities {
        self.read().entities().clone()
    }

    /// Consume the authorizer and return its entity store.
    pub fn into_entities(self) -> Entities {
        self.state
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .into_entities()
    }

    /// Answers `request` with Cedar's decision and runs the obligation for
    /// that decision, as [`Authorizer::is_authorized`] does (see the
    /// [type documentation](Self) for how concurrent requests interact).
    ///
    /// # Errors
    /// If the obligation fails, the store is left as it was before the
    /// request and the error carries Cedar's decision. A policy enforcement
    /// point must not grant access on error.
    ///
    /// [`Authorizer::is_authorized`]: super::Authorizer::is_authorized
    pub fn is_authorized(&self, request: &Request) -> Result<Decision, ObligationError> {
        for _ in 0..self.max_attempts {
            let snapshot = self.read().snapshot();
            match self.run(request, snapshot.store) {
                Outcome::Answered(answer) => return answer,
                Outcome::Commit(decision, transaction) => {
                    if self.write().commit(transaction, snapshot.version).is_ok() {
                        return Ok(decision);
                    }
                }
            }
        }
        let mut state = self.write();
        match self.run(request, state.snapshot().store) {
            Outcome::Answered(answer) => answer,
            Outcome::Commit(decision, transaction) => {
                state.install(transaction.store, &transaction.written);
                Ok(decision)
            }
        }
    }

    /// Runs `request` on `store`, a snapshot of the committed store.
    fn run(&self, request: &Request, store: BasicEntityStore) -> Outcome {
        let result = self.engine.evaluate(request, store.entities());
        let decision = result.decision;
        if let CommandKind::Skip = self.interpreter.obligation(decision).inner_kind() {
            return Outcome::Answered(Ok(decision));
        }
        let store = RecordingStore::new(store, justification_uids());
        match self.interpreter.execute(request, &result, store) {
            Ok(store) => Outcome::Commit(decision, store.finish()),
            Err(error) => Outcome::Answered(Err(ObligationError { decision, error })),
        }
    }

    // A panic while the lock is held cannot leave the committed state
    // inconsistent: `VersionedStore::install` updates the versions before it
    // replaces the store, so at worst some versions are newer than needed,
    // which only causes extra conflicts. The poisoned lock is therefore
    // safe to keep using.
    fn read(&self) -> RwLockReadGuard<'_, VersionedStore> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, VersionedStore> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }
}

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

//! Stress tests of the concurrent authorizers: several threads send
//! requests that update the same entities at the same time.

#![cfg(feature = "concurrent")]

use std::{str::FromStr, thread};

use strobilus::{
    Context, Decision, Entities, EntityUid, ObligationError, OptimisticAuthorizer,
    PessimisticAuthorizer, PolicySet, Request, parse_obligations,
};

const THREADS: usize = 8;
const REQUESTS_PER_THREAD: usize = 40;
const INITIAL_COUNTER: i64 = 100;

const ENTITIES: &str = r#"[
    { "uid": { "type": "User", "id": "alice" }, "attrs": { "counter": 100 }, "parents": [] },
    { "uid": { "type": "User", "id": "bob" }, "attrs": { "counter": 100 }, "parents": [] },
    { "uid": { "type": "Document", "id": "doc" }, "attrs": { "reads": 0 }, "parents": [] }
]"#;

/// What the tests need from both authorizers.
trait Shared: Sync {
    fn authorize(&self, request: Request) -> Result<Decision, ObligationError>;
    fn store(&self) -> serde_json::Value;
}

impl Shared for OptimisticAuthorizer {
    fn authorize(&self, request: Request) -> Result<Decision, ObligationError> {
        self.is_authorized(request)
    }

    fn store(&self) -> serde_json::Value {
        self.to_json_value().expect("serializable store")
    }
}

impl Shared for PessimisticAuthorizer {
    fn authorize(&self, request: Request) -> Result<Decision, ObligationError> {
        self.is_authorized(request)
    }

    fn store(&self) -> serde_json::Value {
        self.to_json_value().expect("serializable store")
    }
}

fn parts(policies: &str, obligations: &str) -> (PolicySet, strobilus::CommandSet, Entities) {
    (
        PolicySet::from_str(policies).expect("valid policies"),
        parse_obligations(obligations).expect("valid obligations"),
        Entities::from_json_str(ENTITIES, None).expect("valid entities"),
    )
}

fn optimistic(policies: &str, obligations: &str) -> OptimisticAuthorizer {
    let (policies, obligations, entities) = parts(policies, obligations);
    OptimisticAuthorizer::new(policies, obligations, entities)
}

fn pessimistic(policies: &str, obligations: &str) -> PessimisticAuthorizer {
    let (policies, obligations, entities) = parts(policies, obligations);
    PessimisticAuthorizer::new(policies, obligations, entities)
}

fn request(principal: &str) -> Request {
    Request::new(
        EntityUid::from_str(&format!(r#"User::"{principal}""#)).expect("valid UID"),
        EntityUid::from_str(r#"Action::"read""#).expect("valid UID"),
        EntityUid::from_str(r#"Document::"doc""#).expect("valid UID"),
        Context::empty(),
        None,
    )
    .expect("valid request")
}

/// Sends `REQUESTS_PER_THREAD` requests from each of `THREADS` threads at
/// once, request `i` (counting over all threads) coming from
/// `principals[i % principals.len()]`. Returns, for each principal, the
/// answers to its requests, an error being replaced by the decision it
/// carries.
fn hammer<A: Shared>(
    authorizer: &A,
    principals: &[&'static str],
) -> Vec<Vec<Result<Decision, Decision>>> {
    let answers: Vec<(usize, Result<Decision, Decision>)> = thread::scope(|scope| {
        let workers: Vec<_> = (0..THREADS)
            .map(|thread| {
                scope.spawn(move || {
                    (0..REQUESTS_PER_THREAD)
                        .map(|i| {
                            let principal = (thread * REQUESTS_PER_THREAD + i) % principals.len();
                            let answer = authorizer
                                .authorize(request(principals[principal]))
                                .map_err(|error| error.decision());
                            (principal, answer)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().expect("worker does not panic"))
            .collect()
    });
    let mut by_principal = vec![Vec::new(); principals.len()];
    for (principal, answer) in answers {
        by_principal[principal].push(answer);
    }
    by_principal
}

fn attr(store: &serde_json::Value, id: &str, attr: &str) -> serde_json::Value {
    store
        .as_array()
        .expect("an array of entities")
        .iter()
        .find(|entity| entity["uid"]["id"] == id)
        .unwrap_or_else(|| panic!("entity {id} exists"))["attrs"][attr]
        .clone()
}

fn decrements_are_not_lost(authorizer: &impl Shared) {
    let principals = ["alice", "bob"];

    let answers = hammer(authorizer, &principals);

    let store = authorizer.store();
    for (principal, answers) in principals.iter().zip(&answers) {
        assert!(answers.iter().all(Result::is_ok), "{answers:?}");
        let allows = answers
            .iter()
            .filter(|answer| **answer == Ok(Decision::Allow))
            .count();
        let allows = i64::try_from(allows).expect("small count");
        assert_eq!(attr(&store, principal, "counter"), INITIAL_COUNTER - allows);
        // Each principal sends more requests than its initial counter, and
        // a request is only denied once the counter is 0.
        assert_eq!(allows, INITIAL_COUNTER);
    }
}

const COUNTER_POLICY: &str = "permit(principal, action, resource) when { principal.counter > 0 };";
const DECREMENT: &str =
    r#"on allow { updateAttribute(principal, "counter", principal.counter - 1); }"#;

#[test]
fn optimistic_authorizer_loses_no_decrement() {
    decrements_are_not_lost(&optimistic(COUNTER_POLICY, DECREMENT));
}

#[test]
fn optimistic_authorizer_with_one_attempt_loses_no_decrement() {
    // Most conflicting requests run alone after their first attempt.
    decrements_are_not_lost(&optimistic(COUNTER_POLICY, DECREMENT).with_max_attempts(1));
}

#[test]
fn pessimistic_authorizer_loses_no_decrement() {
    decrements_are_not_lost(&pessimistic(COUNTER_POLICY, DECREMENT));
}

/// Requests from `ghost`, who is not in the store, fail on their second
/// command, after the first one has updated the shared document on the
/// working copy.
fn failed_obligations_leave_the_store_unchanged(authorizer: &impl Shared) {
    let principals = ["alice", "ghost"];

    let answers = hammer(authorizer, &principals);

    let store = authorizer.store();
    assert!(
        answers[0]
            .iter()
            .all(|answer| *answer == Ok(Decision::Allow))
    );
    assert!(
        answers[1]
            .iter()
            .all(|answer| *answer == Err(Decision::Allow))
    );
    let successes = i64::try_from(answers[0].len()).expect("small count");
    assert_eq!(attr(&store, "doc", "reads"), successes);
    assert_eq!(
        attr(&store, "alice", "counter"),
        INITIAL_COUNTER - successes
    );
    assert_eq!(
        attr(&store, "alice", "permits"),
        serde_json::json!(["everyone"])
    );
    // Only alice, bob and the document: no `Justification` entity is left.
    assert_eq!(store.as_array().map(Vec::len), Some(3));
}

const EVERYONE_POLICY: &str = r#"@strobilus_id("everyone") permit(principal, action, resource);"#;
const READ_THEN_DECREMENT: &str = r#"on allow {
    updateAttribute(resource, "reads", resource.reads + 1);
    updateAttribute(principal, "counter", principal.counter - 1);
    updateAttribute(principal, "permits", Justification::"Permits".satisfied);
}"#;

#[test]
fn optimistic_authorizer_rolls_back_failed_obligations() {
    failed_obligations_leave_the_store_unchanged(&optimistic(EVERYONE_POLICY, READ_THEN_DECREMENT));
}

#[test]
fn pessimistic_authorizer_rolls_back_failed_obligations() {
    failed_obligations_leave_the_store_unchanged(&pessimistic(
        EVERYONE_POLICY,
        READ_THEN_DECREMENT,
    ));
}

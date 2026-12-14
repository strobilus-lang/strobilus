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

//! Interleavings of optimistic transactions, made deterministic by starting
//! a transaction, committing other requests, and only then committing it.

use std::collections::HashSet;

use cedar_policy_core::{
    ast::{EntityUID, Request},
    authorizer::Decision,
    entities::{Dereference, Entities, EntityJsonParser, NoEntitiesSchema, TCComputation},
    extensions::Extensions,
    parser::parse_policyset,
};

use super::{OptimisticAuthorizer, Outcome};
use crate::{
    authorizer::{Authorizer, PessimisticAuthorizer},
    entities::recording::Transaction,
    interpreter::{CommandName, ExecutionError, tests::snapshot},
    parse_obligations,
};

const ENTITIES: &str = r#"[
    {
        "uid": { "type": "User", "id": "alice" },
        "attrs": { "counter": 10 },
        "parents": [{ "type": "Group", "id": "staff" }]
    },
    {
        "uid": { "type": "User", "id": "bob" },
        "attrs": { "counter": 10 },
        "parents": [{ "type": "Group", "id": "staff" }]
    },
    {
        "uid": { "type": "Group", "id": "staff" },
        "attrs": {},
        "parents": [{ "type": "Group", "id": "all" }]
    },
    { "uid": { "type": "Group", "id": "all" }, "attrs": {}, "parents": [] },
    { "uid": { "type": "Group", "id": "admins" }, "attrs": {}, "parents": [] },
    { "uid": { "type": "Document", "id": "doc" }, "attrs": {}, "parents": [] }
]"#;

const ALICE: &str = r#"User::"alice""#;
const BOB: &str = r#"User::"bob""#;
const GHOST: &str = r#"User::"ghost""#;
const STAFF: &str = r#"Group::"staff""#;
const ALL: &str = r#"Group::"all""#;
const DOC: &str = r#"Document::"doc""#;
const PERMITS: &str = r#"Justification::"Permits""#;
const FORBIDS: &str = r#"Justification::"Forbids""#;

const COUNTER_POLICY: &str = "permit(principal, action, resource) when { principal.counter > 0 };";
const DECREMENT: &str =
    r#"on allow { updateAttribute(principal, "counter", principal.counter - 1); }"#;

fn entities() -> Entities {
    EntityJsonParser::new(
        None::<&NoEntitiesSchema>,
        Extensions::all_available(),
        TCComputation::ComputeNow,
    )
    .from_json_str(ENTITIES)
    .expect("valid entities")
}

fn optimistic(policies: &str, obligations: &str) -> OptimisticAuthorizer {
    OptimisticAuthorizer::new(
        parse_policyset(policies).expect("valid policies"),
        parse_obligations(obligations).expect("valid obligations"),
        entities(),
    )
}

fn sequential(policies: &str, obligations: &str) -> Authorizer {
    Authorizer::new(
        parse_policyset(policies).expect("valid policies"),
        parse_obligations(obligations).expect("valid obligations"),
        entities(),
    )
}

fn request(principal: &str, resource: &str) -> Request {
    Authorizer::request(principal, r#"Action::"read""#, resource).expect("valid request")
}

fn uid(uid: &str) -> EntityUID {
    uid.parse().expect("valid entity UID")
}

fn attr(entities: &Entities, entity: &str, attr: &str) -> Option<String> {
    match entities.entity(&uid(entity)) {
        Dereference::Data(entity) => entity.get(attr).map(ToString::to_string),
        _ => panic!("entity {entity} does not exist"),
    }
}

fn has_justification(entities: &Entities) -> bool {
    entities
        .iter()
        .any(|entity| entity.uid().entity_type().to_string() == "Justification")
}

/// Runs `request` on a snapshot, as the first two steps of an attempt, and
/// returns the transaction to commit with the version of its snapshot.
fn start(authorizer: &OptimisticAuthorizer, request: &Request) -> (Decision, Transaction, u64) {
    let snapshot = authorizer.read().snapshot();
    match authorizer.run(request, snapshot.store) {
        Outcome::Commit(decision, transaction) => (decision, transaction, snapshot.version),
        Outcome::Answered(answer) => panic!("expected a transaction to commit, got {answer:?}"),
    }
}

#[test]
fn read_set_covers_policies_and_obligation() {
    let authorizer = optimistic(
        "permit(principal, action, resource) when { principal in Group::\"staff\" };",
        r#"on allow {
            updateAttribute(principal, "permits", Justification::"Permits".satisfied);
            if (resource has owner) then { updateAttribute(principal, "owned", true); }
        }"#,
    );

    let (decision, transaction, _) = start(&authorizer, &request(ALICE, DOC));

    assert_eq!(decision, Decision::Allow);
    // Cedar looks up alice for `in`, which reads her ancestors; the
    // obligation looks up alice again (as the target of `updateAttribute`)
    // and the document. Its lookups of `Justification::"Permits"` read its
    // own data and are not recorded.
    let expected: HashSet<_> = [ALICE, STAFF, ALL, DOC].into_iter().map(uid).collect();
    assert_eq!(transaction.read_set, expected);
}

#[test]
fn read_set_covers_justification_lookups_by_policies() {
    let authorizer = optimistic(
        r#"permit(principal, action, resource) unless { Justification::"Permits" has satisfied };"#,
        DECREMENT,
    );

    let (_, transaction, _) = start(&authorizer, &request(ALICE, DOC));

    // Policies read the committed store, so the lookup is recorded.
    assert!(transaction.read_set.contains(&uid(PERMITS)));
}

#[test]
fn transaction_conflicts_when_its_read_set_was_written() {
    let authorizer = optimistic(COUNTER_POLICY, DECREMENT);
    let (decision, transaction, version) = start(&authorizer, &request(ALICE, DOC));
    assert_eq!(decision, Decision::Allow);

    assert_eq!(
        authorizer
            .is_authorized(&request(ALICE, DOC))
            .expect("obligation succeeds"),
        Decision::Allow
    );

    assert!(authorizer.write().commit(transaction, version).is_err());
    assert_eq!(
        attr(&authorizer.entities(), ALICE, "counter").as_deref(),
        Some("9")
    );

    // The retry runs on the new store and sees the concurrent decrement.
    let (_, transaction, version) = start(&authorizer, &request(ALICE, DOC));
    assert!(authorizer.write().commit(transaction, version).is_ok());
    assert_eq!(
        attr(&authorizer.entities(), ALICE, "counter").as_deref(),
        Some("8")
    );
}

#[test]
fn disjoint_transactions_commit_by_replay() {
    let authorizer = optimistic(COUNTER_POLICY, DECREMENT);
    let (_, transaction, version) = start(&authorizer, &request(ALICE, DOC));

    authorizer
        .is_authorized(&request(BOB, DOC))
        .expect("obligation succeeds");

    assert!(authorizer.write().commit(transaction, version).is_ok());
    let entities = authorizer.entities();
    assert_eq!(attr(&entities, ALICE, "counter").as_deref(), Some("9"));
    assert_eq!(attr(&entities, BOB, "counter").as_deref(), Some("9"));
}

#[test]
fn hierarchy_change_above_a_read_entity_conflicts() {
    // `User::"u" in Group::"y"` depends on the parents of `Group::"x"`, an
    // ancestor that the transaction itself links to `Group::"p"`. A
    // concurrent commit that links `Group::"x"` to `Group::"y"` must abort
    // it: committing it as it ran would match no sequential order, since the
    // other request saw `User::"u"` outside `Group::"x"`.
    let entities = r#"[
        { "uid": { "type": "User", "id": "u" }, "attrs": {}, "parents": [{ "type": "Group", "id": "p" }] },
        { "uid": { "type": "Group", "id": "p" }, "attrs": {}, "parents": [] },
        { "uid": { "type": "Group", "id": "x" }, "attrs": {}, "parents": [] },
        { "uid": { "type": "Group", "id": "y" }, "attrs": {}, "parents": [] }
    ]"#;
    let obligations = r#"on allow {
        if (resource == Document::"link_x") then {
            addParent(Group::"x", Group::"y");
            if (User::"u" in Group::"x") then { updateAttribute(Group::"x", "reached", true); }
        } else {
            addParent(Group::"p", Group::"x");
            if (User::"u" in Group::"y") then { updateAttribute(User::"u", "reached", true); }
        }
    }"#;
    let parse = || {
        (
            parse_policyset("permit(principal, action, resource);").expect("valid policies"),
            parse_obligations(obligations).expect("valid obligations"),
            EntityJsonParser::new(
                None::<&NoEntitiesSchema>,
                Extensions::all_available(),
                TCComputation::ComputeNow,
            )
            .from_json_str(entities)
            .expect("valid entities"),
        )
    };
    let link_x = request(ALICE, r#"Document::"link_x""#);
    let link_p = request(ALICE, r#"Document::"link_p""#);
    let (policies, commands, store) = parse();
    let authorizer = OptimisticAuthorizer::new(policies, commands, store);

    let (_, transaction, version) = start(&authorizer, &link_p);
    authorizer
        .is_authorized(&link_x)
        .expect("obligation succeeds");
    let conflict = authorizer.write().commit(transaction, version).is_err();
    if conflict {
        authorizer
            .is_authorized(&link_p)
            .expect("obligation succeeds");
    }

    let sequential = |first: &Request, second: &Request| {
        let (policies, commands, store) = parse();
        let mut reference = Authorizer::new(policies, commands, store);
        reference.is_authorized(first).expect("obligation succeeds");
        reference
            .is_authorized(second)
            .expect("obligation succeeds");
        snapshot(reference.entities())
    };
    let result = snapshot(&authorizer.into_entities());
    assert!(
        result == sequential(&link_x, &link_p) || result == sequential(&link_p, &link_x),
        "not serializable: {result:?}"
    );
    assert!(conflict);
}

#[test]
fn justification_entities_cause_no_conflict_and_do_not_leak() {
    let authorizer = optimistic(
        r#"permit(principal, action, resource) unless { Justification::"Permits" has satisfied };"#,
        r#"on allow {
            updateAttribute(principal, "permits", Justification::"Permits".satisfied);
            updateAttribute(principal, "forbids", Justification::"Forbids".satisfied);
            updateAttribute(principal, "counter", principal.counter - 1);
        }"#,
    );
    let (_, transaction, version) = start(&authorizer, &request(ALICE, DOC));

    authorizer
        .is_authorized(&request(BOB, DOC))
        .expect("obligation succeeds");

    // Both obligations created and removed the `Justification` entities,
    // and the policies of the first one read `Justification::"Permits"`.
    assert!(!transaction.read_set.contains(&uid(FORBIDS)));
    assert!(authorizer.write().commit(transaction, version).is_ok());
    let entities = authorizer.entities();
    assert!(!has_justification(&entities));
    assert_eq!(attr(&entities, ALICE, "counter").as_deref(), Some("9"));
    assert_eq!(attr(&entities, BOB, "counter").as_deref(), Some("9"));
}

#[test]
fn failed_obligation_leaves_the_store_unchanged() {
    let authorizer = optimistic(
        "permit(principal, action, resource);",
        r#"on allow {
            updateAttribute(resource, "reads", 1);
            updateAttribute(principal, "counter", principal.counter - 1);
        }"#,
    );
    let before = snapshot(&authorizer.entities());

    let error = authorizer
        .is_authorized(&request(GHOST, DOC))
        .expect_err("obligation fails");

    assert_eq!(error.decision(), Decision::Allow);
    assert!(
        matches!(
            error.error(),
            ExecutionError::Evaluation {
                command: CommandName::UpdateAttribute,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(snapshot(&authorizer.entities()), before);
}

#[test]
fn answers_like_the_sequential_authorizer() {
    let policies = r#"
        @strobilus_id("counter") permit(principal, action, resource) when { principal.counter > 8 };
        @strobilus_id("admins") forbid(principal, action, resource) when { principal in Group::"admins" };
    "#;
    let obligations = r#"
        on allow {
            updateAttribute(principal, "counter", principal.counter - 1);
            updateAttribute(principal, "permits", Justification::"Permits".satisfied);
            if (principal.counter == 8) then { addParent(principal, Group::"admins"); }
        }
        on deny {
            removeParent(principal, Group::"admins");
            updateAttribute(resource, "denied", principal.counter);
        }
    "#;
    let requests = [
        request(ALICE, DOC),
        request(BOB, DOC),
        request(ALICE, DOC),
        request(ALICE, DOC),
        request(GHOST, DOC),
        request(BOB, r#"Document::"missing""#),
        request(ALICE, DOC),
    ];

    for max_attempts in [0, OptimisticAuthorizer::DEFAULT_MAX_ATTEMPTS] {
        let authorizer = optimistic(policies, obligations).with_max_attempts(max_attempts);
        let pessimistic = PessimisticAuthorizer::new(
            parse_policyset(policies).expect("valid policies"),
            parse_obligations(obligations).expect("valid obligations"),
            entities(),
        );
        let mut reference = sequential(policies, obligations);
        for request in &requests {
            let expected = reference
                .is_authorized(request)
                .map_err(|error| error.to_string());
            let answer = authorizer
                .is_authorized(request)
                .map_err(|error| error.to_string());
            assert_eq!(answer, expected);
            let answer = pessimistic
                .is_authorized(request)
                .map_err(|error| error.to_string());
            assert_eq!(answer, expected);
        }
        let expected = snapshot(reference.entities());
        assert_eq!(snapshot(&authorizer.into_entities()), expected);
        assert_eq!(snapshot(&pessimistic.into_entities()), expected);
    }
}

#[test]
fn sequential_authorizer_does_not_accumulate_a_read_set() {
    let mut authorizer = sequential(COUNTER_POLICY, "on deny { removeEntity(principal); }");

    // The obligation for ghost replaces the store with its working copy;
    // the requests of alice and bob, whose obligation is `skip`, do not.
    for principal in [GHOST, ALICE, BOB] {
        authorizer
            .is_authorized(&request(principal, DOC))
            .expect("obligation succeeds");
    }

    assert!(authorizer.entities().extract_read_set().is_empty());
}

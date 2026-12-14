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

//! One group of tests per rule of Lean `Strobilus/Command/Command.lean` and
//! `Strobilus/Command/BasicCommand.lean`.

use std::collections::BTreeSet;

use cedar_policy_core::{
    ast::{EntityUID, PartialValue, Request, Type},
    entities::{Dereference, Entities, EntityJsonParser, NoEntitiesSchema, TCComputation},
    evaluator::EvaluationError,
    extensions::Extensions,
};

use super::{CommandName, ExecutionError, ExpectedType, run_command};
use crate::{
    authorizer::Authorizer,
    entities::{BasicEntityStore, EntityStore},
    parse_obligations,
};

const ENTITIES: &str = r#"[
    {
        "uid": { "type": "User", "id": "alice" },
        "attrs": { "counter": 10, "name": "Alice" },
        "parents": [{ "type": "Group", "id": "staff" }]
    },
    {
        "uid": { "type": "Group", "id": "staff" },
        "attrs": {},
        "parents": [{ "type": "Group", "id": "all" }]
    },
    { "uid": { "type": "Group", "id": "all" }, "attrs": {}, "parents": [] },
    { "uid": { "type": "Document", "id": "doc" }, "attrs": {}, "parents": [] }
]"#;

pub(crate) fn entities() -> Entities {
    EntityJsonParser::new(
        None::<&NoEntitiesSchema>,
        Extensions::all_available(),
        TCComputation::ComputeNow,
    )
    .from_json_str(ENTITIES)
    .expect("valid entities")
}

pub(crate) fn request() -> Request {
    Authorizer::request(
        r#"User::"alice""#,
        r#"Action::"read""#,
        r#"Document::"doc""#,
    )
    .expect("valid request")
}

fn uid(uid: &str) -> EntityUID {
    uid.parse().expect("valid entity UID")
}

/// Runs `commands`, the body of an obligation, as `principal` `User::"alice"`.
fn run(commands: &str) -> Result<BasicEntityStore, ExecutionError> {
    let obligations =
        parse_obligations(&format!("on allow {{ {commands} }}")).expect("valid obligation");
    run_command(
        &obligations.on_allow,
        &request(),
        BasicEntityStore::new(entities()),
    )
}

fn run_ok(commands: &str) -> BasicEntityStore {
    run(commands).expect("the obligation succeeds")
}

fn run_err(commands: &str) -> ExecutionError {
    run(commands).expect_err("the obligation fails")
}

fn contains(store: &BasicEntityStore, entity: &str) -> bool {
    matches!(store.entities().entity(&uid(entity)), Dereference::Data(_))
}

fn attr(store: &BasicEntityStore, entity: &str, attr: &str) -> Option<String> {
    match store.entities().entity(&uid(entity)) {
        Dereference::Data(entity) => entity.get(attr).map(PartialValue::to_string),
        _ => panic!("entity {entity} does not exist"),
    }
}

fn tag(store: &BasicEntityStore, entity: &str, tag: &str) -> Option<String> {
    match store.entities().entity(&uid(entity)) {
        Dereference::Data(entity) => entity.get_tag(tag).map(PartialValue::to_string),
        _ => panic!("entity {entity} does not exist"),
    }
}

fn parents(store: &BasicEntityStore, entity: &str) -> BTreeSet<String> {
    match store.entities().entity(&uid(entity)) {
        Dereference::Data(entity) => entity.parents().map(ToString::to_string).collect(),
        _ => panic!("entity {entity} does not exist"),
    }
}

fn ancestors(store: &BasicEntityStore, entity: &str) -> BTreeSet<String> {
    match store.entities().entity(&uid(entity)) {
        Dereference::Data(entity) => entity.ancestors().map(ToString::to_string).collect(),
        _ => panic!("entity {entity} does not exist"),
    }
}

fn set(uids: &[&str]) -> BTreeSet<String> {
    uids.iter().map(ToString::to_string).collect()
}

/// A deep, order-independent view of a store (Cedar compares entities by UID
/// only).
pub(crate) fn snapshot(entities: &Entities) -> BTreeSet<String> {
    entities
        .iter()
        .map(|entity| {
            let attrs: Vec<_> = entity.attrs().map(|(k, v)| format!("{k}: {v}")).collect();
            let tags: Vec<_> = entity.tags().map(|(k, v)| format!("{k}: {v}")).collect();
            let parents: BTreeSet<_> = entity.parents().map(ToString::to_string).collect();
            let ancestors: BTreeSet<_> = entity.ancestors().map(ToString::to_string).collect();
            format!(
                "{} attrs {attrs:?} tags {tags:?} parents {parents:?} ancestors {ancestors:?}",
                entity.uid()
            )
        })
        .collect()
}

fn assert_entity_does_not_exist(error: ExecutionError, command: CommandName, missing: &str) {
    match &error {
        ExecutionError::EntityDoesNotExist {
            command: c, uid: u, ..
        } => {
            assert_eq!(*c, command);
            assert_eq!(**u, uid(missing));
        }
        _ => panic!("expected an entity-does-not-exist error, got {error:?}"),
    }
}

fn assert_type_error(
    error: ExecutionError,
    command: CommandName,
    expected: ExpectedType,
    actual: Type,
) {
    match &error {
        ExecutionError::TypeError {
            command: c,
            expected: e,
            actual: a,
            ..
        } => {
            assert_eq!(*c, command);
            assert_eq!(*e, expected);
            assert_eq!(**a, actual);
        }
        _ => panic!("expected a type error, got {error:?}"),
    }
}

fn entity_type(name: &str) -> Type {
    Type::Entity {
        ty: name.parse().expect("valid entity type"),
    }
}

// Command.lean: `.concatenation` runs the second command on the store
// returned by the first.

#[test]
fn sequence_threads_the_store() {
    let store = run_ok(
        r#"updateAttribute(principal, "counter", principal.counter - 1);
           updateAttribute(principal, "counter", principal.counter - 1);"#,
    );
    assert_eq!(
        attr(&store, r#"User::"alice""#, "counter").as_deref(),
        Some("8")
    );
}

#[test]
fn sequence_sees_entities_created_earlier() {
    let store = run_ok(
        r#"updateEntity(User::"bob", {"counter": 1}, []);
           updateAttribute(User::"bob", "counter", User::"bob".counter + 1);"#,
    );
    assert_eq!(
        attr(&store, r#"User::"bob""#, "counter").as_deref(),
        Some("2")
    );
}

#[test]
fn sequence_stops_at_the_first_error() {
    let error = run_err(
        r#"updateAttribute(User::"ghost", "counter", 0);
           updateAttribute(principal, "counter", User::"ghost".counter);"#,
    );
    assert_entity_does_not_exist(error, CommandName::UpdateAttribute, r#"User::"ghost""#);
}

// Command.lean: `.conditional` evaluates its condition on the current store.

#[test]
fn if_condition_reads_the_updated_store() {
    let store = run_ok(
        r#"updateAttribute(principal, "counter", 0);
           if (principal.counter == 0) then {
               updateAttribute(principal, "reset", true);
           } else {
               updateAttribute(principal, "reset", false);
           }"#,
    );
    assert_eq!(
        attr(&store, r#"User::"alice""#, "reset").as_deref(),
        Some("true")
    );
}

#[test]
fn if_runs_the_else_branch() {
    let store = run_ok(
        r#"if (principal.counter == 0) then {
               updateAttribute(principal, "reset", true);
           } else {
               updateAttribute(principal, "reset", false);
           }"#,
    );
    assert_eq!(
        attr(&store, r#"User::"alice""#, "reset").as_deref(),
        Some("false")
    );
}

#[test]
fn if_without_else_skips() {
    let store = run_ok(r#"if (false) then { updateAttribute(principal, "counter", 0); }"#);
    assert_eq!(snapshot(store.entities()), snapshot(&entities()));
}

#[test]
fn if_condition_must_be_boolean() {
    let error = run_err(r#"if (principal.counter) then { removeEntity(principal); }"#);
    assert_type_error(error, CommandName::If, ExpectedType::Bool, Type::Long);
}

#[test]
fn skip_leaves_the_store_unchanged() {
    let obligations =
        parse_obligations(r#"on deny { removeEntity(principal); }"#).expect("valid obligation");
    let store = run_command(
        &obligations.on_allow,
        &request(),
        BasicEntityStore::new(entities()),
    )
    .expect("skip succeeds");
    assert_eq!(snapshot(store.entities()), snapshot(&entities()));
}

// BasicCommand.lean: `UpdateAttribute`.

#[test]
fn update_attribute_replaces_a_value() {
    let store = run_ok(r#"updateAttribute(principal, "counter", 42);"#);
    assert_eq!(
        attr(&store, r#"User::"alice""#, "counter").as_deref(),
        Some("42")
    );
    assert_eq!(
        attr(&store, r#"User::"alice""#, "name").as_deref(),
        Some(r#""Alice""#)
    );
}

#[test]
fn update_attribute_adds_a_missing_attribute() {
    let store = run_ok(r#"updateAttribute(resource, "owner", principal);"#);
    assert_eq!(
        attr(&store, r#"Document::"doc""#, "owner").as_deref(),
        Some(r#"User::"alice""#)
    );
}

#[test]
fn update_attribute_on_a_missing_entity_fails() {
    let error = run_err(r#"updateAttribute(User::"ghost", "counter", 0);"#);
    let snippet = error.source_loc().and_then(|loc| loc.snippet());
    assert_eq!(snippet, Some(r#"User::"ghost""#));
    assert_entity_does_not_exist(error, CommandName::UpdateAttribute, r#"User::"ghost""#);
}

#[test]
fn update_attribute_requires_an_entity_uid() {
    let error = run_err(r#"updateAttribute("alice", "counter", 0);"#);
    assert_type_error(
        error,
        CommandName::UpdateAttribute,
        ExpectedType::EntityUid,
        Type::String,
    );
}

#[test]
fn update_attribute_evaluates_the_value_before_looking_up_the_entity() {
    let error = run_err(r#"updateAttribute(User::"ghost", "counter", User::"ghost".counter);"#);
    assert!(
        matches!(
            &error,
            ExecutionError::Evaluation { command: CommandName::UpdateAttribute, error, .. }
                if matches!(**error, EvaluationError::EntityDoesNotExist(_))
        ),
        "{error:?}"
    );
}

// BasicCommand.lean: `RemoveAttribute`.

#[test]
fn remove_attribute_removes_it() {
    let store = run_ok(r#"removeAttribute(principal, "counter");"#);
    assert_eq!(attr(&store, r#"User::"alice""#, "counter"), None);
    assert_eq!(
        attr(&store, r#"User::"alice""#, "name").as_deref(),
        Some(r#""Alice""#)
    );
}

#[test]
fn remove_attribute_without_the_attribute_is_a_no_op() {
    let store = run_ok(r#"removeAttribute(principal, "missing");"#);
    assert_eq!(snapshot(store.entities()), snapshot(&entities()));
}

#[test]
fn remove_attribute_on_a_missing_entity_fails() {
    let error = run_err(r#"removeAttribute(User::"ghost", "counter");"#);
    assert_entity_does_not_exist(error, CommandName::RemoveAttribute, r#"User::"ghost""#);
}

#[test]
fn remove_attribute_requires_an_entity_uid() {
    let error = run_err(r#"removeAttribute(principal.counter, "counter");"#);
    assert_type_error(
        error,
        CommandName::RemoveAttribute,
        ExpectedType::EntityUid,
        Type::Long,
    );
}

// BasicCommand.lean: `AddParent`.

#[test]
fn add_parent_adds_it() {
    let store = run_ok(r#"addParent(resource, Group::"staff");"#);
    assert_eq!(
        parents(&store, r#"Document::"doc""#),
        set(&[r#"Group::"staff""#])
    );
    // Rust also keeps the transitive closure; Lean adds only the parent.
    assert_eq!(
        ancestors(&store, r#"Document::"doc""#),
        set(&[r#"Group::"staff""#, r#"Group::"all""#])
    );
}

#[test]
fn add_parent_accepts_a_parent_that_does_not_exist() {
    let store = run_ok(r#"addParent(principal, Group::"new");"#);
    assert!(parents(&store, r#"User::"alice""#).contains(r#"Group::"new""#));
}

#[test]
fn add_parent_on_a_missing_entity_fails() {
    let error = run_err(r#"addParent(User::"ghost", Group::"staff");"#);
    assert_entity_does_not_exist(error, CommandName::AddParent, r#"User::"ghost""#);
}

#[test]
fn add_parent_requires_entity_uids() {
    let error = run_err(r#"addParent("alice", Group::"staff");"#);
    assert_type_error(
        error,
        CommandName::AddParent,
        ExpectedType::EntityUid,
        Type::String,
    );
    let error = run_err(r#"addParent(principal, "staff");"#);
    assert_type_error(
        error,
        CommandName::AddParent,
        ExpectedType::EntityUid,
        Type::String,
    );
}

#[test]
fn add_parent_rejects_a_cycle() {
    // No Lean counterpart: Cedar's transitive closure rejects cycles.
    let error = run_err(r#"addParent(Group::"all", User::"alice");"#);
    assert!(
        matches!(
            error,
            ExecutionError::Store {
                command: CommandName::AddParent,
                ..
            }
        ),
        "{error:?}"
    );
}

// BasicCommand.lean: `RemoveParent`.

#[test]
fn remove_parent_removes_it() {
    let store = run_ok(r#"removeParent(principal, Group::"staff");"#);
    assert_eq!(parents(&store, r#"User::"alice""#), set(&[]));
    assert_eq!(ancestors(&store, r#"User::"alice""#), set(&[]));
}

#[test]
fn remove_parent_of_a_non_parent_is_a_no_op() {
    let store = run_ok(r#"removeParent(principal, Group::"other");"#);
    assert_eq!(snapshot(store.entities()), snapshot(&entities()));
}

#[test]
fn remove_parent_on_a_missing_entity_fails() {
    let error = run_err(r#"removeParent(User::"ghost", Group::"staff");"#);
    assert_entity_does_not_exist(error, CommandName::RemoveParent, r#"User::"ghost""#);
}

#[test]
fn remove_parent_requires_entity_uids() {
    let error = run_err(r#"removeParent(principal.name, Group::"staff");"#);
    assert_type_error(
        error,
        CommandName::RemoveParent,
        ExpectedType::EntityUid,
        Type::String,
    );
    let error = run_err(r#"removeParent(principal, ["staff"]);"#);
    assert_type_error(
        error,
        CommandName::RemoveParent,
        ExpectedType::EntityUid,
        Type::Set,
    );
}

// BasicCommand.lean: `UpdateEntity`.

#[test]
fn update_entity_creates_an_entity() {
    let store = run_ok(r#"updateEntity(User::"bob", {"counter": 1}, [Group::"staff"]);"#);
    assert_eq!(
        attr(&store, r#"User::"bob""#, "counter").as_deref(),
        Some("1")
    );
    assert_eq!(
        parents(&store, r#"User::"bob""#),
        set(&[r#"Group::"staff""#])
    );
}

#[test]
fn update_entity_replaces_an_entity() {
    let store = run_ok(r#"updateEntity(principal, {"level": 3}, []);"#);
    assert_eq!(
        attr(&store, r#"User::"alice""#, "level").as_deref(),
        Some("3")
    );
    assert_eq!(attr(&store, r#"User::"alice""#, "counter"), None);
    assert_eq!(parents(&store, r#"User::"alice""#), set(&[]));
}

#[test]
fn update_entity_requires_an_entity_uid() {
    let error = run_err(r#"updateEntity("bob", {}, []);"#);
    assert_type_error(
        error,
        CommandName::UpdateEntity,
        ExpectedType::EntityUid,
        Type::String,
    );
}

#[test]
fn update_entity_requires_a_record_of_attributes() {
    let error = run_err(r#"updateEntity(User::"bob", 1, []);"#);
    assert_type_error(
        error,
        CommandName::UpdateEntity,
        ExpectedType::Record,
        Type::Long,
    );
}

#[test]
fn update_entity_requires_a_set_of_ancestors() {
    let error = run_err(r#"updateEntity(User::"bob", {}, Group::"staff");"#);
    assert_type_error(
        error,
        CommandName::UpdateEntity,
        ExpectedType::Set,
        entity_type("Group"),
    );
}

#[test]
fn update_entity_requires_entity_uid_ancestors() {
    let error = run_err(r#"updateEntity(User::"bob", {}, [Group::"staff", "all"]);"#);
    assert_type_error(
        error,
        CommandName::UpdateEntity,
        ExpectedType::EntityUid,
        Type::String,
    );
}

#[test]
fn update_entity_resets_the_tags() {
    let entities = EntityJsonParser::new(
        None::<&NoEntitiesSchema>,
        Extensions::all_available(),
        TCComputation::ComputeNow,
    )
    .from_json_str(
        r#"[{
            "uid": { "type": "User", "id": "alice" },
            "attrs": { "counter": 10 },
            "parents": [],
            "tags": { "t": 1 }
        }]"#,
    )
    .expect("valid entities");
    let obligations =
        parse_obligations(r#"on allow { updateEntity(principal, {"counter": 0}, []); }"#)
            .expect("valid obligation");
    let before = BasicEntityStore::new(entities);
    assert_eq!(tag(&before, r#"User::"alice""#, "t").as_deref(), Some("1"));
    let store =
        run_command(&obligations.on_allow, &request(), before).expect("the obligation succeeds");
    assert_eq!(tag(&store, r#"User::"alice""#, "t"), None);
    assert_eq!(
        attr(&store, r#"User::"alice""#, "counter").as_deref(),
        Some("0")
    );
}

#[test]
fn update_entity_takes_three_arguments() {
    assert!(parse_obligations(r#"on allow { updateEntity(User::"bob", {}, [], {}); }"#).is_err());
}

// BasicCommand.lean: `RemoveEntity`.

#[test]
fn remove_entity_removes_it() {
    let store = run_ok(r#"removeEntity(resource);"#);
    assert!(!contains(&store, r#"Document::"doc""#));
}

#[test]
fn remove_entity_on_a_missing_entity_is_a_no_op() {
    let store = run_ok(r#"removeEntity(User::"ghost");"#);
    assert_eq!(snapshot(store.entities()), snapshot(&entities()));
}

#[test]
fn remove_entity_requires_an_entity_uid() {
    let error = run_err(r#"removeEntity({"id": "doc"});"#);
    assert_type_error(
        error,
        CommandName::RemoveEntity,
        ExpectedType::EntityUid,
        Type::Record,
    );
}

// Evaluator.lean: Cedar evaluation errors are propagated.

fn assert_evaluation_error(error: ExecutionError, check: fn(&EvaluationError) -> bool) {
    match &error {
        ExecutionError::Evaluation { error: inner, .. } if check(inner) => {}
        _ => panic!("unexpected error {error:?}"),
    }
}

#[test]
fn arithmetic_overflow_is_an_error() {
    let error = run_err(r#"updateAttribute(principal, "counter", 9223372036854775807 + 1);"#);
    assert_evaluation_error(error, |e| matches!(e, EvaluationError::IntegerOverflow(_)));
}

#[test]
fn extension_errors_are_errors() {
    let error = run_err(r#"updateAttribute(principal, "limit", decimal("not a decimal"));"#);
    assert_evaluation_error(error, |e| {
        matches!(e, EvaluationError::FailedExtensionFunctionExecution(_))
    });
}

#[test]
fn missing_attributes_are_errors() {
    let error = run_err(r#"updateAttribute(principal, "counter", principal.missing);"#);
    assert_evaluation_error(error, |e| {
        matches!(e, EvaluationError::EntityAttrDoesNotExist(_))
    });
}

#[test]
fn extension_functions_are_available() {
    let store = run_ok(r#"updateAttribute(principal, "limit", decimal("1.5"));"#);
    let limit = attr(&store, r#"User::"alice""#, "limit");
    assert_eq!(limit.as_deref(), Some(r#"decimal("1.5")"#));
}

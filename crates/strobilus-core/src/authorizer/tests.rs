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

use cedar_policy_core::{authorizer::Decision, entities::Dereference, parser::parse_policyset};

use super::Authorizer;
use crate::interpreter::{
    CommandName, ExecutionError,
    tests::{entities, request, snapshot},
};
use crate::parse_obligations;

fn authorizer(policies: &str, obligations: &str) -> Authorizer {
    Authorizer::new(
        parse_policyset(policies).expect("valid policies"),
        parse_obligations(obligations).expect("valid obligations"),
        entities(),
    )
}

fn attr(authorizer: &Authorizer, entity: &str, attr: &str) -> Option<String> {
    let uid = entity.parse().expect("valid entity UID");
    match authorizer.entities().entity(&uid) {
        Dereference::Data(entity) => entity.get(attr).map(ToString::to_string),
        _ => panic!("entity {entity} does not exist"),
    }
}

fn has_justification(authorizer: &Authorizer) -> bool {
    authorizer
        .entities()
        .iter()
        .any(|entity| entity.uid().entity_type().to_string() == "Justification")
}

#[test]
fn successful_obligations_are_committed() {
    let mut authorizer = authorizer(
        "permit(principal, action, resource);",
        r#"on allow { updateAttribute(principal, "counter", principal.counter - 1); }"#,
    );
    for _ in 0..2 {
        let decision = authorizer
            .is_authorized(&request())
            .expect("obligation succeeds");
        assert_eq!(decision, Decision::Allow);
    }
    assert_eq!(
        attr(&authorizer, r#"User::"alice""#, "counter").as_deref(),
        Some("8")
    );
}

#[test]
fn failed_obligation_leaves_the_store_unchanged() {
    let mut authorizer = authorizer(
        "permit(principal, action, resource);",
        r#"on allow {
            updateAttribute(principal, "counter", 0);
            updateAttribute(principal, "permits", Justification::"Permits".satisfied);
            updateEntity(User::"bob", {}, [], {});
            removeEntity(resource);
            updateAttribute(User::"ghost", "counter", 0);
        }"#,
    );
    let before = snapshot(authorizer.entities());

    let error = authorizer
        .is_authorized(&request())
        .expect_err("obligation fails");

    assert_eq!(error.decision(), Decision::Allow);
    assert!(
        matches!(
            error.error(),
            ExecutionError::EntityDoesNotExist {
                command: CommandName::UpdateAttribute,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(snapshot(authorizer.entities()), before);
    assert!(!has_justification(&authorizer));
}

#[test]
fn failed_on_deny_obligation_carries_deny() {
    let mut authorizer = authorizer(
        "forbid(principal, action, resource);",
        r#"on deny {
            updateAttribute(principal, "denied", true);
            if (principal.denied) then { addParent(Group::"all", principal); }
        }"#,
    );
    let before = snapshot(authorizer.entities());

    let error = authorizer
        .is_authorized(&request())
        .expect_err("obligation fails");

    assert_eq!(error.decision(), Decision::Deny);
    assert!(
        matches!(
            error.error(),
            ExecutionError::Store {
                command: CommandName::AddParent,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(snapshot(authorizer.entities()), before);
    assert!(!has_justification(&authorizer));
}

#[test]
fn justification_entities_exist_only_while_the_obligation_runs() {
    let mut authorizer = authorizer(
        r#"@strobilus_id("p") permit(principal, action, resource);
           @strobilus_id("f") forbid(principal, action, resource) when { principal.counter < 0 };"#,
        r#"on allow {
            updateAttribute(principal, "permits", Justification::"Permits".satisfied);
            updateAttribute(principal, "forbids", Justification::"Forbids".unsatisfied);
        }"#,
    );

    let decision = authorizer
        .is_authorized(&request())
        .expect("obligation succeeds");

    assert_eq!(decision, Decision::Allow);
    assert_eq!(
        attr(&authorizer, r#"User::"alice""#, "permits").as_deref(),
        Some(r#"["p"]"#)
    );
    assert_eq!(
        attr(&authorizer, r#"User::"alice""#, "forbids").as_deref(),
        Some(r#"["f"]"#)
    );
    assert!(!has_justification(&authorizer));
}

#[test]
fn on_deny_obligation_runs_on_deny() {
    let mut authorizer = authorizer(
        "forbid(principal, action, resource);",
        r#"on allow { updateAttribute(principal, "allowed", true); }
           on deny { updateAttribute(principal, "denied", true); }"#,
    );

    let decision = authorizer
        .is_authorized(&request())
        .expect("obligation succeeds");

    assert_eq!(decision, Decision::Deny);
    assert_eq!(
        attr(&authorizer, r#"User::"alice""#, "denied").as_deref(),
        Some("true")
    );
    assert_eq!(attr(&authorizer, r#"User::"alice""#, "allowed"), None);
}

#[test]
fn omitted_obligation_leaves_the_store_unchanged() {
    let mut authorizer = authorizer(
        "permit(principal, action, resource);",
        r#"on deny { removeEntity(principal); }"#,
    );
    let before = snapshot(authorizer.entities());

    let decision = authorizer
        .is_authorized(&request())
        .expect("obligation succeeds");

    assert_eq!(decision, Decision::Allow);
    assert_eq!(snapshot(authorizer.entities()), before);
}

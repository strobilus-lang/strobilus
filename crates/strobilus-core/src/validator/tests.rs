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

//! Accept and reject tests for each rule of Lean
//! `Strobilus/Validation/Typechecker.lean`, plus the regression cases of
//! the validator probe of 2026-12-13.

use cedar_policy_core::{
    ast::EntityType,
    extensions::Extensions,
    validator::{
        ValidationError, ValidatorSchema,
        types::{EntityLUB, EntityRecordKind, Type},
    },
};

use super::{StrobilusTypeError, StrobilusTypeWarning, StrobilusValidationResult, Validator};
use crate::{interpreter::CommandName, parse_obligations};

const SCHEMA: &str = r#"
entity Group;
entity Folder;
entity User in [Group] {
    counter: Long,
    active: Bool,
    manager?: User,
    nickname?: String,
    nick2?: String,
    profile: { age: Long, bio?: String },
};
entity Admin in [Group] { level: Long };
entity Document in [Folder] { owner: User };
entity Color enum ["red", "blue"];
action read appliesTo { principal: [User], resource: [Document] };
"#;

/// Two principal types for one action.
const TWO_PRINCIPALS: &str = r#"
entity User { counter: Long, nickname?: String };
entity Admin { level: Long };
entity Document;
action read appliesTo { principal: [User, Admin], resource: [Document] };
"#;

/// The schema of `.worktrees/logs/probe/validator-probe-main.rs`.
const PROBE_SCHEMA: &str = r#"
entity User { counter: Long, manager?: User, nickname?: String, nick2?: String };
entity File;
action read appliesTo { principal: [User], resource: [File] };
"#;

fn validate_with(schema: &str, obligations: &str) -> StrobilusValidationResult {
    let (schema, _) = ValidatorSchema::from_cedarschema_str(schema, Extensions::all_available())
        .expect("valid schema");
    let commands = parse_obligations(obligations).expect("valid obligations");
    Validator::new(commands, schema).validate()
}

/// Validates `body` as the `on allow` obligation against [`SCHEMA`].
fn validate(body: &str) -> StrobilusValidationResult {
    validate_with(SCHEMA, &format!("on allow {{ {body} }}"))
}

fn messages(result: &StrobilusValidationResult) -> Vec<String> {
    result.errors().iter().map(ToString::to_string).collect()
}

#[track_caller]
fn assert_valid(result: &StrobilusValidationResult) {
    assert!(
        result.is_valid(),
        "unexpected errors: {:#?}",
        messages(result)
    );
}

#[track_caller]
fn accepts(body: &str) {
    assert_valid(&validate(body));
}

/// The only error reported for `body`.
#[track_caller]
fn rejects(body: &str) -> StrobilusTypeError {
    single_error(&validate(body))
}

#[track_caller]
fn single_error(result: &StrobilusValidationResult) -> StrobilusTypeError {
    match result.errors() {
        [error] => error.clone(),
        _ => panic!("expected one error, got {:#?}", messages(result)),
    }
}

fn entity_type_name(name: &str) -> EntityType {
    name.parse().expect("valid entity type")
}

fn entity_type(name: &str) -> Type {
    Type::EntityOrRecord(EntityRecordKind::Entity(EntityLUB::single_entity(
        entity_type_name(name),
    )))
}

fn snippet(error: &StrobilusTypeError) -> &str {
    error
        .source_loc()
        .and_then(|loc| loc.snippet())
        .expect("the error has a source location")
}

fn is_cedar_error(error: &StrobilusTypeError, command: CommandName) -> bool {
    matches!(error, StrobilusTypeError::Cedar { command: c, .. } if *c == command)
}

fn is_unsafe_optional_access(error: &StrobilusTypeError) -> bool {
    matches!(
        error,
        StrobilusTypeError::Cedar { error, .. }
            if matches!(**error, ValidationError::UnsafeOptionalAttributeAccess(_))
    )
}

// Regression tests: the six cases of the validator probe of 2026-12-13.

fn probe(obligations: &str) -> StrobilusValidationResult {
    validate_with(PROBE_SCHEMA, obligations)
}

#[test]
fn probe_a_ill_typed_update_attribute_target_is_rejected() {
    let error = single_error(&probe(
        r#"on allow { updateAttribute(principal.manager, "counter", 1); }"#,
    ));
    assert!(is_cedar_error(&error, CommandName::UpdateAttribute));
    assert!(is_unsafe_optional_access(&error));
    assert_eq!(snippet(&error), "principal.manager");
}

#[test]
fn probe_b_ill_typed_update_attribute_value_is_rejected() {
    let error = single_error(&probe(
        r#"on allow { updateAttribute(principal, "counter", principal.manager.counter); }"#,
    ));
    assert!(is_cedar_error(&error, CommandName::UpdateAttribute));
    assert!(is_unsafe_optional_access(&error));
}

#[test]
fn probe_c_non_boolean_condition_is_rejected() {
    let error = single_error(&probe(
        r#"on allow {
            if (principal.counter) then {
                updateAttribute(principal, "counter", 1);
            } else {
                updateAttribute(principal, "counter", 2);
            }
        }"#,
    ));
    assert_eq!(
        error,
        StrobilusTypeError::NonBooleanCondition {
            actual: Box::new(Type::primitive_long()),
            source_loc: error.source_loc().cloned(),
        }
    );
    assert_eq!(snippet(&error), "principal.counter");
}

#[test]
fn probe_d_ill_typed_remove_entity_target_is_rejected() {
    let error = single_error(&probe(r#"on allow { removeEntity(principal.manager); }"#));
    assert!(is_cedar_error(&error, CommandName::RemoveEntity));
    assert!(is_unsafe_optional_access(&error));
}

#[test]
fn probe_e_read_after_remove_attribute_is_rejected() {
    let error = single_error(&probe(
        r#"on allow {
            if (principal has nickname) then {
                removeAttribute(principal, "nickname");
                updateAttribute(principal, "nick2", principal.nickname);
            }
        }"#,
    ));
    assert!(is_cedar_error(&error, CommandName::UpdateAttribute));
    assert!(is_unsafe_optional_access(&error));
    assert_eq!(snippet(&error), "principal.nickname");
}

#[test]
fn probe_f_read_after_update_attribute_is_accepted() {
    // Lean `filtₐ₁` keeps the capability that `updateAttribute` just added.
    assert_valid(&probe(
        r#"on allow {
            updateAttribute(principal, "nickname", "x");
            updateAttribute(principal, "nick2", principal.nickname);
        }"#,
    ));
}

#[test]
fn update_attribute_filters_after_adding_the_capability() {
    // Lean applies `filtₐ₁` to α ∪ {(e, f)}: updating `manager` on
    // `principal.manager` forgets `principal.manager has manager`, since
    // `principal.manager` may be `principal` itself.
    let error = single_error(&probe(
        r#"on allow {
            if (principal has manager) then {
                updateAttribute(principal.manager, "manager", principal);
                updateAttribute(principal, "counter", principal.manager.manager.counter);
            }
        }"#,
    ));
    assert!(is_cedar_error(&error, CommandName::UpdateAttribute));
    assert!(is_unsafe_optional_access(&error));
}

// `typeOfUpdateAttribute`.

#[test]
fn update_attribute_accepts_a_value_of_the_attribute_type() {
    accepts(r#"updateAttribute(principal, "counter", principal.counter - 1);"#);
    accepts(r#"updateAttribute(principal, "active", !principal.active);"#);
    accepts(r#"updateAttribute(principal, "profile", principal.profile);"#);
    accepts(r#"updateAttribute(resource, "owner", principal);"#);
}

#[test]
fn update_attribute_requires_exactly_the_attribute_type() {
    // Exact type equality, as in Lean: `true` has type True, not Bool.
    let error = rejects(r#"updateAttribute(principal, "active", true);"#);
    assert_eq!(
        error,
        StrobilusTypeError::AttributeTypeMismatch {
            command: CommandName::UpdateAttribute,
            entity_type: Box::new(entity_type_name("User")),
            attr: "active".into(),
            expected: Box::new(Type::primitive_boolean()),
            actual: Box::new(Type::True),
            source_loc: error.source_loc().cloned(),
        }
    );
    assert_eq!(snippet(&error), "true");
    let message = error.to_string();
    assert!(
        message.contains("attribute `active` of `User` has type Bool, but the value has type True")
            && message.contains("the types must be exactly equal")
            && message.contains("the literals `true` and `false` have types True and False"),
        "unclear message: {message}"
    );
}

#[test]
fn update_attribute_rejects_a_value_of_another_type() {
    let error = rejects(r#"updateAttribute(principal, "counter", "ten");"#);
    assert!(matches!(
        &error,
        StrobilusTypeError::AttributeTypeMismatch { expected, actual, .. }
            if **expected == Type::primitive_long() && **actual == Type::primitive_string()
    ));
    assert!(!error.to_string().contains("literals"));
    // No width subtyping on records either.
    let error = rejects(r#"updateAttribute(principal, "profile", {age: 3});"#);
    assert!(matches!(
        error,
        StrobilusTypeError::AttributeTypeMismatch { .. }
    ));
}

#[test]
fn update_attribute_requires_an_entity_target() {
    let error = rejects(r#"updateAttribute("alice", "counter", 1);"#);
    assert_eq!(
        error,
        StrobilusTypeError::ExpectedEntity {
            command: CommandName::UpdateAttribute,
            actual: Box::new(Type::primitive_string()),
            source_loc: error.source_loc().cloned(),
        }
    );
}

#[test]
fn update_attribute_types_the_value_before_checking_the_target() {
    // Lean types `uid` and `newValue` before `expectEntityType`.
    let error = rejects(r#"updateAttribute("alice", "counter", principal.manager);"#);
    assert!(is_unsafe_optional_access(&error));
}

#[test]
fn update_attribute_requires_a_declared_attribute() {
    let error = rejects(r#"updateAttribute(principal, "missing", 1);"#);
    assert!(matches!(
        &error,
        StrobilusTypeError::UnknownAttribute { attr, .. } if attr == "missing"
    ));
    assert_eq!(
        snippet(&error),
        r#"updateAttribute(principal, "missing", 1)"#
    );
}

#[test]
fn update_attribute_rejects_actions() {
    let error = rejects(r#"updateAttribute(action, "counter", 1);"#);
    assert!(matches!(
        error,
        StrobilusTypeError::UnknownEntityType {
            command: CommandName::UpdateAttribute,
            ..
        }
    ));
}

#[test]
fn update_attribute_forgets_capabilities_that_read_the_attribute() {
    // filtₐ₁("manager") removes `(principal.manager, nickname)`...
    let error = rejects(
        r#"if (principal has manager && principal.manager has nickname) then {
               updateAttribute(principal, "manager", principal);
               updateAttribute(principal, "nick2", principal.manager.nickname);
           }"#,
    );
    assert!(is_unsafe_optional_access(&error));
    // ...but keeps `(principal, manager)`, added by the command itself.
    accepts(
        r#"if (principal has manager && principal.manager has nickname) then {
               updateAttribute(principal, "manager", principal);
               updateAttribute(principal, "counter", principal.manager.counter);
           }"#,
    );
    // Other capabilities survive.
    accepts(
        r#"if (principal has nickname) then {
               updateAttribute(principal, "counter", 1);
               updateAttribute(principal, "nick2", principal.nickname);
           }"#,
    );
}

// `typeOfRemoveAttribute`.

#[test]
fn remove_attribute_accepts_an_optional_attribute() {
    accepts(r#"removeAttribute(principal, "nickname");"#);
}

#[test]
fn remove_attribute_rejects_a_required_attribute() {
    let error = rejects(r#"removeAttribute(principal, "counter");"#);
    assert!(matches!(
        &error,
        StrobilusTypeError::RequiredAttribute { attr, .. } if attr == "counter"
    ));
    assert_eq!(snippet(&error), r#"removeAttribute(principal, "counter")"#);
}

#[test]
fn remove_attribute_requires_a_declared_attribute_of_an_entity() {
    assert!(matches!(
        rejects(r#"removeAttribute(principal, "missing");"#),
        StrobilusTypeError::UnknownAttribute { .. }
    ));
    assert!(matches!(
        rejects(r#"removeAttribute(principal.profile, "bio");"#),
        StrobilusTypeError::ExpectedEntity { .. }
    ));
}

#[test]
fn remove_attribute_forgets_the_attribute_and_what_reads_it() {
    // filtₐ₂("manager") removes `(principal, manager)` and
    // `(principal.manager, nickname)`.
    let error = rejects(
        r#"if (principal has manager && principal.manager has nickname) then {
               removeAttribute(principal, "manager");
               updateAttribute(principal, "counter", principal.manager.counter);
           }"#,
    );
    assert!(is_unsafe_optional_access(&error));
    // Whatever entity loses `manager`, it may be `principal`.
    let error = rejects(
        r#"if (principal has manager) then {
               removeAttribute(principal.manager, "manager");
               updateAttribute(principal, "counter", principal.manager.counter);
           }"#,
    );
    assert!(is_unsafe_optional_access(&error));
    // Other capabilities survive.
    accepts(
        r#"if (principal has nickname) then {
               removeAttribute(principal, "nick2");
               updateAttribute(principal, "nick2", principal.nickname);
           }"#,
    );
}

// `typeOfAddParent` and `typeOfRemoveParent`.

#[test]
fn parent_commands_accept_a_parent_type() {
    accepts(r#"addParent(principal, Group::"staff");"#);
    accepts(r#"removeParent(principal, Group::"staff");"#);
    accepts(r#"addParent(resource, Folder::"shared");"#);
}

#[test]
fn parent_commands_reject_other_types() {
    for command in ["addParent", "removeParent"] {
        let error = rejects(&format!(r#"{command}(principal, Folder::"shared");"#));
        assert!(
            matches!(&error, StrobilusTypeError::InvalidParentType { parent_type, .. }
                if parent_type.to_string() == "Folder"),
            "{error:?}"
        );
        assert_eq!(snippet(&error), r#"Folder::"shared""#);
        assert!(matches!(
            rejects(&format!(r#"{command}(principal, "staff");"#)),
            StrobilusTypeError::ExpectedEntity { .. }
        ));
        assert!(matches!(
            rejects(&format!(r#"{command}(1, Group::"staff");"#)),
            StrobilusTypeError::ExpectedEntity { .. }
        ));
        assert!(matches!(
            rejects(&format!(r#"{command}(action, Group::"staff");"#)),
            StrobilusTypeError::UnknownEntityType { .. }
        ));
        // Lean gives enumerated entity types no ancestors.
        assert!(matches!(
            rejects(&format!(r#"{command}(Color::"red", Group::"staff");"#)),
            StrobilusTypeError::InvalidParentType { .. }
        ));
    }
}

#[test]
fn parent_commands_forget_capabilities_that_use_in() {
    let guarded = r#"(if principal in Group::"staff" then principal else principal)"#;
    for command in ["addParent", "removeParent"] {
        let error = rejects(&format!(
            r#"if ({guarded} has nickname) then {{
                   {command}(principal, Group::"staff");
                   updateAttribute(principal, "nick2", {guarded}.nickname);
               }}"#
        ));
        assert!(is_unsafe_optional_access(&error));
        accepts(&format!(
            r#"if ({guarded} has nickname && principal has nick2) then {{
                   {command}(principal, Group::"staff");
                   updateAttribute(principal, "nickname", principal.nick2);
               }}"#
        ));
    }
    accepts(&format!(
        r#"if ({guarded} has nickname) then {{
               updateAttribute(principal, "nick2", {guarded}.nickname);
           }}"#
    ));
}

// `typeOfUpdateEntity`.

const USER_ATTRS: &str = "counter: 1, active: principal.active, profile: principal.profile";

#[test]
fn update_entity_accepts_the_schema_attributes_and_parents() {
    accepts(&format!(
        r#"updateEntity(User::"bob", {{{USER_ATTRS}}}, [Group::"staff"]);"#
    ));
    accepts(&format!(
        r#"updateEntity(principal, {{{USER_ATTRS}}}, []);"#
    ));
    accepts(r#"updateEntity(Folder::"shared", {}, []);"#);
}

#[test]
fn update_entity_requires_the_required_attributes() {
    let error =
        rejects(r#"updateEntity(User::"bob", {counter: 1, profile: principal.profile}, []);"#);
    assert!(matches!(
        &error,
        StrobilusTypeError::MissingRequiredAttribute { attr, .. } if attr == "active"
    ));
    assert_eq!(snippet(&error), "{counter: 1, profile: principal.profile}");
}

#[test]
fn update_entity_requires_declared_attributes() {
    let error = rejects(&format!(
        r#"updateEntity(User::"bob", {{{USER_ATTRS}, extra: 1}}, []);"#
    ));
    assert!(matches!(
        &error,
        StrobilusTypeError::UnknownAttribute { command: CommandName::UpdateEntity, attr, .. }
            if attr == "extra"
    ));
}

#[test]
fn update_entity_requires_exactly_the_attribute_types() {
    let error = rejects(
        r#"updateEntity(User::"bob", {counter: 1, active: true, profile: principal.profile}, []);"#,
    );
    assert!(matches!(
        &error,
        StrobilusTypeError::AttributeTypeMismatch { command: CommandName::UpdateEntity, attr, actual, .. }
            if attr == "active" && **actual == Type::True
    ));
}

#[test]
fn update_entity_requires_the_same_optionality() {
    // Lean compares qualified types: the attributes of a record literal are
    // required, `nickname` is optional.
    let error = rejects(&format!(
        r#"updateEntity(User::"bob", {{{USER_ATTRS}, nickname: "b"}}, []);"#
    ));
    assert!(matches!(
        &error,
        StrobilusTypeError::AttributeOptionalityMismatch { attr, required_in_schema: false, .. }
            if attr == "nickname"
    ));
}

#[test]
fn update_entity_requires_a_record_of_attributes() {
    let error = rejects(r#"updateEntity(User::"bob", 1, []);"#);
    assert!(matches!(
        &error,
        StrobilusTypeError::ExpectedRecord { actual, .. } if **actual == Type::primitive_long()
    ));
}

#[test]
fn update_entity_requires_an_entity_of_the_schema() {
    assert!(matches!(
        rejects(r#"updateEntity("bob", {}, []);"#),
        StrobilusTypeError::ExpectedEntity { .. }
    ));
    assert!(matches!(
        rejects(r#"updateEntity(action, {}, []);"#),
        StrobilusTypeError::UnknownEntityType { .. }
    ));
}

#[test]
fn update_entity_requires_a_set_literal_of_parents() {
    let error = rejects(
        r#"updateEntity(Folder::"shared", {}, if true then [Group::"staff"] else [Group::"staff"]);"#,
    );
    assert!(matches!(
        error,
        StrobilusTypeError::ParentsNotASetLiteral { .. }
    ));
}

#[test]
fn update_entity_requires_parents_of_parent_types() {
    let error = rejects(&format!(
        r#"updateEntity(User::"bob", {{{USER_ATTRS}}}, [Group::"staff", Folder::"shared"]);"#
    ));
    assert!(matches!(
        &error,
        StrobilusTypeError::InvalidParentType {
            command: CommandName::UpdateEntity,
            ..
        }
    ));
    assert_eq!(snippet(&error), r#"Folder::"shared""#);
    assert!(matches!(
        rejects(&format!(
            r#"updateEntity(User::"bob", {{{USER_ATTRS}}}, ["staff"]);"#
        )),
        StrobilusTypeError::ExpectedEntity { .. }
    ));
    // Lean types every parent before checking their types.
    let error = rejects(&format!(
        r#"updateEntity(User::"bob", {{{USER_ATTRS}}}, [Folder::"shared", principal.manager]);"#
    ));
    assert!(is_unsafe_optional_access(&error));
}

#[test]
fn update_entity_forgets_capabilities_on_its_entity_type() {
    let error = rejects(&format!(
        r#"if (principal has nickname) then {{
               updateEntity(User::"bob", {{{USER_ATTRS}}}, []);
               updateAttribute(principal, "nick2", principal.nickname);
           }}"#
    ));
    assert!(is_unsafe_optional_access(&error));
    accepts(
        r#"if (principal has nickname) then {
               updateEntity(Folder::"shared", {}, []);
               updateAttribute(principal, "nick2", principal.nickname);
           }"#,
    );
}

// `typeOfRemoveEntity`.

#[test]
fn remove_entity_accepts_an_entity_of_the_schema() {
    accepts(r#"removeEntity(resource);"#);
    accepts(r#"removeEntity(Color::"red");"#);
}

#[test]
fn remove_entity_requires_an_entity_of_the_schema() {
    assert!(matches!(
        rejects(r#"removeEntity(1);"#),
        StrobilusTypeError::ExpectedEntity { .. }
    ));
    assert!(matches!(
        rejects(r#"removeEntity(action);"#),
        StrobilusTypeError::UnknownEntityType {
            command: CommandName::RemoveEntity,
            ..
        }
    ));
}

#[test]
fn remove_entity_forgets_capabilities_on_its_entity_type() {
    let error = rejects(
        r#"if (principal has nickname) then {
               removeEntity(User::"bob");
               updateAttribute(principal, "nick2", principal.nickname);
           }"#,
    );
    assert!(is_unsafe_optional_access(&error));
    accepts(
        r#"if (principal has nickname) then {
               removeEntity(resource);
               updateAttribute(principal, "nick2", principal.nickname);
           }"#,
    );
}

// `typeOfLit`: entity literals must be declared.

#[test]
fn entity_literals_must_be_declared() {
    let error = rejects(r#"removeEntity(Unknown::"x");"#);
    assert!(matches!(
        &error,
        StrobilusTypeError::UndeclaredEntity { command: CommandName::RemoveEntity, uid, .. }
            if uid.to_string() == r#"Unknown::"x""#
    ));
    assert_eq!(snippet(&error), r#"Unknown::"x""#);
    // Cedar's typechecker accepts undeclared values of enumerated types.
    assert!(matches!(
        rejects(r#"removeEntity(Color::"green");"#),
        StrobilusTypeError::UndeclaredEntity { .. }
    ));
    assert!(matches!(
        rejects(r#"if (action == Action::"write") then { removeEntity(resource); }"#),
        StrobilusTypeError::UndeclaredEntity {
            command: CommandName::If,
            ..
        }
    ));
}

#[test]
fn entity_literals_that_typing_skips_are_not_checked() {
    // Lean `typeOfAnd` does not type the right operand of `false && _`.
    let result =
        validate(r#"if (false && Unknown::"x" == principal) then { removeEntity(resource); }"#);
    assert_valid(&result);
    assert!(matches!(
        result.warnings(),
        [StrobilusTypeWarning::ConditionAlwaysFalse { .. }]
    ));
}

// `.conditional`.

#[test]
fn conditional_adds_the_condition_capabilities_to_the_then_branch_only() {
    accepts(
        r#"if (principal has nickname) then {
               updateAttribute(principal, "nick2", principal.nickname);
           }"#,
    );
    let error = rejects(
        r#"if (principal has nickname) then {
               updateAttribute(principal, "counter", 0);
           } else {
               updateAttribute(principal, "nick2", principal.nickname);
           }"#,
    );
    assert!(is_unsafe_optional_access(&error));
}

#[test]
fn conditional_keeps_the_capabilities_of_both_branches() {
    accepts(
        r#"if (principal.counter > 0) then {
               updateAttribute(principal, "nickname", "a");
           } else {
               updateAttribute(principal, "nickname", "b");
           }
           updateAttribute(principal, "nick2", principal.nickname);"#,
    );
    let error = rejects(
        r#"if (principal.counter > 0) then {
               updateAttribute(principal, "nickname", "a");
           }
           updateAttribute(principal, "nick2", principal.nickname);"#,
    );
    assert!(is_unsafe_optional_access(&error));
}

#[test]
fn conditional_typechecks_only_the_then_branch_of_a_true_condition() {
    let result = validate(
        r#"if (true) then {
               updateAttribute(principal, "nickname", "a");
           } else {
               updateAttribute(principal, "missing", 1);
           }
           updateAttribute(principal, "nick2", principal.nickname);"#,
    );
    assert_valid(&result);
    assert!(matches!(
        result.warnings(),
        [StrobilusTypeWarning::ConditionAlwaysTrue { .. }]
    ));
    assert_eq!(
        result.warnings()[0]
            .source_loc()
            .and_then(|loc| loc.snippet()),
        Some("true")
    );
}

#[test]
fn conditional_typechecks_only_the_else_branch_of_a_false_condition() {
    let result = validate(
        r#"if (false) then {
               updateAttribute(principal, "missing", 1);
           }"#,
    );
    assert_valid(&result);
    assert!(matches!(
        result.warnings(),
        [StrobilusTypeWarning::ConditionAlwaysFalse { .. }]
    ));
}

#[test]
fn conditional_warns_only_if_the_condition_is_constant_in_every_environment() {
    let result = validate_with(
        TWO_PRINCIPALS,
        r#"on allow { if (principal is User) then { removeEntity(resource); } }"#,
    );
    assert_valid(&result);
    assert_eq!(result.warnings(), &[]);
}

#[test]
fn conditional_requires_a_well_typed_condition() {
    let error = rejects(r#"if (principal.nickname == "a") then { removeEntity(resource); }"#);
    assert!(is_cedar_error(&error, CommandName::If));
    assert!(is_unsafe_optional_access(&error));
}

// `.concatenation`.

#[test]
fn sequence_reports_the_errors_of_every_command() {
    let result = validate(
        r#"updateAttribute(principal, "missing", 1);
           removeAttribute(principal, "counter");"#,
    );
    assert!(matches!(
        result.errors(),
        [
            StrobilusTypeError::UnknownAttribute { .. },
            StrobilusTypeError::RequiredAttribute { .. }
        ]
    ));
}

// `typecheckObligation` and `validate`.

#[test]
fn obligations_are_typechecked_separately_from_no_capabilities() {
    let result = validate_with(
        SCHEMA,
        r#"on allow { updateAttribute(principal, "nickname", "a"); }
           on deny { updateAttribute(principal, "nick2", principal.nickname); }"#,
    );
    let error = single_error(&result);
    assert!(is_unsafe_optional_access(&error));
    let result = validate_with(
        SCHEMA,
        r#"on allow { removeEntity(resource); } on deny { removeAttribute(principal, "counter"); }"#,
    );
    assert!(matches!(
        single_error(&result),
        StrobilusTypeError::RequiredAttribute { .. }
    ));
}

#[test]
fn every_request_environment_is_typechecked() {
    let result = validate_with(
        TWO_PRINCIPALS,
        r#"on allow { updateAttribute(principal, "counter", 1); }"#,
    );
    let error = single_error(&result);
    assert!(matches!(
        &error,
        StrobilusTypeError::UnknownAttribute { entity_type, .. } if entity_type.to_string() == "Admin"
    ));
}

#[test]
fn errors_are_reported_once_and_in_source_order() {
    let schema =
        format!("{SCHEMA}\naction write appliesTo {{ principal: [User], resource: [Document] }};");
    let obligations = r#"on allow {
        removeAttribute(principal, "counter");
        updateAttribute(principal, "missing", 1);
        if (principal.counter) then { removeEntity(resource); }
    }
    on deny { updateAttribute(principal, "active", true); }"#;
    let result = validate_with(&schema, obligations);
    assert_eq!(result.errors().len(), 4, "{:#?}", messages(&result));
    let starts: Vec<_> = result
        .errors()
        .iter()
        .map(|error| error.source_loc().expect("located").start())
        .collect();
    assert!(starts.is_sorted(), "{starts:?}");
    assert_eq!(validate_with(&schema, obligations), result);
}

#[test]
fn types_are_shown_with_lean_names() {
    let error = rejects(r#"updateAttribute(principal, "profile", {age: 3, bio: [true]});"#);
    assert!(
        error
            .to_string()
            .contains("the value has type {age: Long, bio: Set<True>}"),
        "{error}"
    );
}

#[test]
fn update_attribute_compares_entity_types() {
    let error = rejects(r#"updateAttribute(principal, "counter", principal);"#);
    assert!(matches!(
        &error,
        StrobilusTypeError::AttributeTypeMismatch { actual, .. } if **actual == entity_type("User")
    ));
}

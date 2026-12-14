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

use std::collections::HashSet;
use std::fmt;

use cedar_policy_core::{
    ast::{EntityType, EntityUID},
    parser::Loc,
    validator::{
        ValidationError,
        types::{EntityRecordKind, Type},
    },
};
use smol_str::SmolStr;
use thiserror::Error;

use crate::interpreter::CommandName;

/// A type error in an obligation, found by
/// [`Validator::validate`](super::Validator::validate).
///
/// Each variant is a check of Lean `Strobilus/Validation/Typechecker.lean`
/// that failed. `source_loc` is the location of the argument, condition or
/// command that caused the error, when the obligation was parsed from source.
#[derive(Debug, Clone, Error, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StrobilusTypeError {
    /// Cedar's typechecker rejected an argument or a condition. Lean:
    /// `typeOf` fails. Cedar's message calls the obligation policy
    /// `on allow` or `on deny`.
    #[error("`{command}`: {error}")]
    Cedar {
        command: CommandName,
        error: Box<ValidationError>,
        source_loc: Option<Loc>,
    },

    /// An entity literal whose entity type, enumerated value or action is
    /// not declared in the schema. Lean: `typeOfLit` fails with
    /// `unknownEntity`.
    #[error("`{command}`: entity `{uid}` is not declared in the schema")]
    UndeclaredEntity {
        command: CommandName,
        uid: Box<EntityUID>,
        source_loc: Option<Loc>,
    },

    /// Cedar's typechecker failed on an argument or a condition without
    /// giving a reason, for instance because the expression is nested too
    /// deeply. Lean: `typeOf` fails.
    #[error("`{command}`: the expression cannot be typed")]
    Untyped {
        command: CommandName,
        source_loc: Option<Loc>,
    },

    /// An argument that must be an entity has another type. Lean:
    /// `expectEntityType`.
    #[error(
        "`{command}`: expected an entity of a single entity type, got an expression of type {}",
        ShowType(.actual)
    )]
    ExpectedEntity {
        command: CommandName,
        actual: Box<Type>,
        source_loc: Option<Loc>,
    },

    /// The attributes of `updateEntity` are not a record. Lean:
    /// `expectRecordType`.
    #[error(
        "`updateEntity`: expected a record of attributes, got an expression of type {}",
        ShowType(.actual)
    )]
    ExpectedRecord {
        actual: Box<Type>,
        source_loc: Option<Loc>,
    },

    /// The condition of an `if` is not a boolean. Lean: the
    /// `unexpectedType` case of `.conditional` in `typeOfCommand`.
    #[error(
        "`if`: expected a boolean condition, got an expression of type {}",
        ShowType(.actual)
    )]
    NonBooleanCondition {
        actual: Box<Type>,
        source_loc: Option<Loc>,
    },

    /// The entity type of the target is not an entity type of the schema;
    /// actions are not. Lean: `getSchemaRecord` or `getEntrySchema`.
    #[error("`{command}`: `{entity_type}` is not an entity type of the schema")]
    UnknownEntityType {
        command: CommandName,
        entity_type: Box<EntityType>,
        source_loc: Option<Loc>,
    },

    /// The schema declares no attribute `attr` for the entity type. Lean:
    /// `getAttrRecord`.
    #[error("`{command}`: entity type `{entity_type}` has no attribute `{attr}`")]
    UnknownAttribute {
        command: CommandName,
        entity_type: Box<EntityType>,
        attr: SmolStr,
        source_loc: Option<Loc>,
    },

    /// The value of an attribute does not have exactly the type that the
    /// schema declares. Lean: `fieldTy.getType = valTyExpr.typeOf` in
    /// `typeOfUpdateAttribute`, `validateAttrs₁` in `typeOfUpdateEntity`.
    ///
    /// The types must be equal: Cedar's subtyping does not apply, so the
    /// literal `true`, of type `True`, is not a valid value for a `Bool`
    /// attribute.
    #[error(
        "`{command}`: attribute `{attr}` of `{entity_type}` has type {}, but the value has type {}; the types must be exactly equal{}",
        ShowType(.expected),
        ShowType(.actual),
        exact_equality_hint(.actual)
    )]
    AttributeTypeMismatch {
        command: CommandName,
        entity_type: Box<EntityType>,
        attr: SmolStr,
        expected: Box<Type>,
        actual: Box<Type>,
        source_loc: Option<Loc>,
    },

    /// An attribute of the record given to `updateEntity` is required where
    /// the schema makes it optional, or the reverse. Lean: `validateAttrs₁`
    /// compares qualified types.
    ///
    /// The attributes of a record literal are always required, so a record
    /// literal cannot give a value to an optional attribute.
    #[error(
        "`updateEntity`: attribute `{attr}` of `{entity_type}` is {} in the schema but {} in the record; they must match, and the attributes of a record literal are always required",
        required_or_optional(*.required_in_schema),
        required_or_optional(!*.required_in_schema)
    )]
    AttributeOptionalityMismatch {
        entity_type: Box<EntityType>,
        attr: SmolStr,
        required_in_schema: bool,
        source_loc: Option<Loc>,
    },

    /// The record given to `updateEntity` lacks a required attribute. Lean:
    /// `validateAttrs₂`.
    #[error("`updateEntity`: the record has no attribute `{attr}`, which `{entity_type}` requires")]
    MissingRequiredAttribute {
        entity_type: Box<EntityType>,
        attr: SmolStr,
        source_loc: Option<Loc>,
    },

    /// `removeAttribute` on a required attribute. Lean: the
    /// `fieldTy.isRequired` check in `typeOfRemoveAttribute`.
    #[error(
        "`removeAttribute`: attribute `{attr}` of `{entity_type}` is required and cannot be removed"
    )]
    RequiredAttribute {
        entity_type: Box<EntityType>,
        attr: SmolStr,
        source_loc: Option<Loc>,
    },

    /// The schema does not allow entities of type `parent_type` to be
    /// parents of entities of type `entity_type`. Lean: the
    /// `entry.ancestors` checks of `typeOfAddParent`, `typeOfRemoveParent`
    /// and `typeOfUpdateEntity`.
    #[error(
        "`{command}`: entities of type `{parent_type}` cannot be parents of entities of type `{entity_type}`"
    )]
    InvalidParentType {
        command: CommandName,
        entity_type: Box<EntityType>,
        parent_type: Box<EntityType>,
        source_loc: Option<Loc>,
    },

    /// The parents of `updateEntity` are not a set literal `[...]`. Lean:
    /// the `otherExpr` case of `typeOfUpdateEntity`.
    #[error(
        "`updateEntity`: the parents must be a set literal `[...]`, got an expression of type {}",
        ShowType(.actual)
    )]
    ParentsNotASetLiteral {
        actual: Box<Type>,
        source_loc: Option<Loc>,
    },

    /// After `updateEntity` or `removeEntity`, an expression of the known
    /// capabilities no longer typechecks. Lean: `filtₜ` fails.
    #[error(
        "`{command}`: cannot update the known attributes after changing an entity of type `{entity_type}`, because one of their expressions does not typecheck"
    )]
    CapabilityFilter {
        command: CommandName,
        entity_type: Box<EntityType>,
        source_loc: Option<Loc>,
    },
}

impl StrobilusTypeError {
    /// The location of the argument, condition or command that caused the
    /// error, if known.
    pub fn source_loc(&self) -> Option<&Loc> {
        match self {
            Self::Cedar { source_loc, .. }
            | Self::UndeclaredEntity { source_loc, .. }
            | Self::Untyped { source_loc, .. }
            | Self::ExpectedEntity { source_loc, .. }
            | Self::ExpectedRecord { source_loc, .. }
            | Self::NonBooleanCondition { source_loc, .. }
            | Self::UnknownEntityType { source_loc, .. }
            | Self::UnknownAttribute { source_loc, .. }
            | Self::AttributeTypeMismatch { source_loc, .. }
            | Self::AttributeOptionalityMismatch { source_loc, .. }
            | Self::MissingRequiredAttribute { source_loc, .. }
            | Self::RequiredAttribute { source_loc, .. }
            | Self::InvalidParentType { source_loc, .. }
            | Self::ParentsNotASetLiteral { source_loc, .. }
            | Self::CapabilityFilter { source_loc, .. } => source_loc.as_ref(),
        }
    }
}

/// A warning about an obligation, found by
/// [`Validator::validate`](super::Validator::validate). Warnings do not make
/// an obligation invalid.
#[derive(Debug, Clone, Error, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StrobilusTypeWarning {
    /// In every request environment where it is typechecked, the condition
    /// has type `True`: like Lean, the validator then does not typecheck the
    /// `else` branch.
    #[error(
        "the `if` condition is always true: the `else` branch never runs and is not typechecked"
    )]
    ConditionAlwaysTrue { source_loc: Option<Loc> },

    /// In every request environment where it is typechecked, the condition
    /// has type `False`: like Lean, the validator then does not typecheck the
    /// `then` branch.
    #[error(
        "the `if` condition is always false: the `then` branch never runs and is not typechecked"
    )]
    ConditionAlwaysFalse { source_loc: Option<Loc> },
}

impl StrobilusTypeWarning {
    /// The location of the condition, if known.
    pub fn source_loc(&self) -> Option<&Loc> {
        match self {
            Self::ConditionAlwaysTrue { source_loc }
            | Self::ConditionAlwaysFalse { source_loc } => source_loc.as_ref(),
        }
    }
}

/// The result of [`Validator::validate`](super::Validator::validate).
///
/// Errors and warnings are deduplicated and sorted by source location, then
/// by message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StrobilusValidationResult {
    errors: Vec<StrobilusTypeError>,
    warnings: Vec<StrobilusTypeWarning>,
}

impl StrobilusValidationResult {
    pub(crate) fn new(
        errors: Vec<StrobilusTypeError>,
        warnings: Vec<StrobilusTypeWarning>,
    ) -> Self {
        Self {
            errors: sorted(errors, StrobilusTypeError::source_loc),
            warnings: sorted(warnings, StrobilusTypeWarning::source_loc),
        }
    }

    /// True if there are no errors (warnings are allowed).
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }

    /// The errors, sorted by source location.
    pub fn errors(&self) -> &[StrobilusTypeError] {
        &self.errors
    }

    /// The warnings, sorted by source location.
    pub fn warnings(&self) -> &[StrobilusTypeWarning] {
        &self.warnings
    }
}

/// Removes duplicates, keeping the first occurrence, then sorts stably by
/// location and message.
fn sorted<T>(items: Vec<T>, source_loc: impl Fn(&T) -> Option<&Loc>) -> Vec<T>
where
    T: Clone + Eq + std::hash::Hash + fmt::Display,
{
    let mut seen = HashSet::new();
    let mut items: Vec<T> = items
        .into_iter()
        .filter(|item| seen.insert(item.clone()))
        .collect();
    items.sort_by_cached_key(|item| {
        (
            source_loc(item).map(|loc| (loc.start(), loc.end())),
            item.to_string(),
        )
    });
    items
}

/// Shows a validator type with the names used in the Lean formalization for
/// the types of the boolean literals, which Cedar displays as internal
/// names.
struct ShowType<'a>(&'a Type);

impl fmt::Display for ShowType<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Type::Never => f.write_str("Never"),
            Type::True => f.write_str("True"),
            Type::False => f.write_str("False"),
            Type::Set {
                element_type: Some(element_type),
            } => write!(f, "Set<{}>", ShowType(element_type)),
            Type::Set { element_type: None } => f.write_str("Set"),
            Type::EntityOrRecord(EntityRecordKind::Record { attrs, .. }) => {
                f.write_str("{")?;
                for (i, (name, attr)) in attrs.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    let optional = if attr.is_required { "" } else { "?" };
                    write!(f, "{name}{optional}: {}", ShowType(&attr.attr_type))?;
                }
                f.write_str("}")
            }
            Type::EntityOrRecord(EntityRecordKind::AnyEntity) => f.write_str("Entity"),
            ty => write!(f, "{ty}"),
        }
    }
}

/// Explains exact equality when the value type involves the types of the
/// boolean literals, the usual surprise.
fn exact_equality_hint(actual: &Type) -> &'static str {
    if mentions_boolean_literal(actual) {
        ": subtyping does not apply, and the literals `true` and `false` have types True and False, not Bool"
    } else {
        ""
    }
}

fn mentions_boolean_literal(ty: &Type) -> bool {
    match ty {
        Type::True | Type::False => true,
        Type::Set {
            element_type: Some(element_type),
        } => mentions_boolean_literal(element_type),
        Type::EntityOrRecord(EntityRecordKind::Record { attrs, .. }) => attrs
            .iter()
            .any(|(_, attr)| mentions_boolean_literal(&attr.attr_type)),
        _ => false,
    }
}

fn required_or_optional(required: bool) -> &'static str {
    if required { "required" } else { "optional" }
}

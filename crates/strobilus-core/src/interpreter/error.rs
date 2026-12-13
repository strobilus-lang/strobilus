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

use std::fmt;

use cedar_policy_core::{
    ast::{EntityUID, Type},
    entities::err::EntitiesError,
    evaluator::EvaluationError,
    parser::Loc,
};
use thiserror::Error;

use crate::{DisplayChain, entities::EntityStoreError};

/// Error raised while executing an obligation.
///
/// The variants mirror the error kinds of the Lean semantics
/// (`Strobilus/Spec/Value.lean`) where one exists. `source_loc` is the
/// location of the argument or condition that caused the error, when the
/// command was parsed from source.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ExecutionError {
    /// The target entity of `updateAttribute`, `removeAttribute`,
    /// `addParent` or `removeParent` is not in the store. Lean:
    /// `entityDoesNotExist`.
    #[error("`{command}`: entity `{uid}` does not exist")]
    EntityDoesNotExist {
        command: CommandName,
        uid: Box<EntityUID>,
        source_loc: Option<Loc>,
    },

    /// An argument or `if` condition evaluated to a value of the wrong type.
    /// Lean: `typeError`.
    #[error("`{command}`: expected {expected}, got a value of type {actual}")]
    TypeError {
        command: CommandName,
        expected: ExpectedType,
        actual: Box<Type>,
        source_loc: Option<Loc>,
    },

    /// Cedar failed to evaluate an argument or `if` condition. Lean:
    /// `cedarError` from `evaluate`, for instance `entityDoesNotExist` or
    /// `attrDoesNotExist` on an attribute access, `arithBoundsError`
    /// ([`EvaluationError::IntegerOverflow`]) or `extensionError`
    /// ([`EvaluationError::FailedExtensionFunctionExecution`]).
    #[error("`{command}`: {}", DisplayChain(.error))]
    Evaluation {
        command: CommandName,
        error: Box<EvaluationError>,
        source_loc: Option<Loc>,
    },

    /// The store rejected the update, see [`EntityStoreError::Entities`].
    /// No Lean counterpart.
    #[error("`{command}`: the entity store rejected the update: {}", DisplayChain(.error))]
    Store {
        command: CommandName,
        error: Box<EntitiesError>,
        source_loc: Option<Loc>,
    },

    /// Adding or removing the `Justification` entities failed. No Lean
    /// counterpart: `Justification` entities exist only in the Rust
    /// implementation.
    #[error("failed to update the `Justification` entities: {error}")]
    Justification { error: EntityStoreError },
}

impl ExecutionError {
    /// The location of the argument or condition that caused the error, if
    /// known.
    pub fn source_loc(&self) -> Option<&Loc> {
        match self {
            Self::EntityDoesNotExist { source_loc, .. }
            | Self::TypeError { source_loc, .. }
            | Self::Evaluation { source_loc, .. }
            | Self::Store { source_loc, .. } => source_loc.as_ref(),
            Self::Justification { .. } => None,
        }
    }
}

/// The command, or the `if` condition, whose execution failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommandName {
    UpdateAttribute,
    RemoveAttribute,
    AddParent,
    RemoveParent,
    UpdateEntity,
    RemoveEntity,
    /// The condition of an `if`.
    If,
}

impl fmt::Display for CommandName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UpdateAttribute => "updateAttribute",
            Self::RemoveAttribute => "removeAttribute",
            Self::AddParent => "addParent",
            Self::RemoveParent => "removeParent",
            Self::UpdateEntity => "updateEntity",
            Self::RemoveEntity => "removeEntity",
            Self::If => "if",
        })
    }
}

/// The type an argument or condition must have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExpectedType {
    /// An entity UID. Lean: `Value.asEntityUID`.
    EntityUid,
    /// A boolean. Lean: `Value.asBool`.
    Bool,
    /// A record, as the attributes (and, in Rust only, the tags) of
    /// `updateEntity`.
    Record,
    /// A set, as the ancestors of `updateEntity`.
    Set,
}

impl fmt::Display for ExpectedType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EntityUid => "an entity UID",
            Self::Bool => "a boolean",
            Self::Record => "a record",
            Self::Set => "a set",
        })
    }
}

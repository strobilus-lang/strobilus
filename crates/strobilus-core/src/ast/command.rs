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

use cedar_policy_core::{ast::Expr, parser::Loc};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandKind<T = ()> {
    AddParent(Expr<T>, Expr<T>),
    RemoveParent(Expr<T>, Expr<T>),
    /// `updateEntity(uid, attrs, parents)`: the entity gets exactly these
    /// attributes and parents, and no tags.
    UpdateEntity(Box<Expr<T>>, Box<Expr<T>>, Box<Expr<T>>),
    RemoveEntity(Expr<T>),
    UpdateAttribute(Expr<T>, String, Expr<T>),
    RemoveAttribute(Expr<T>, String),
    Sequence(Box<Command<T>>, Box<Command<T>>),
    IfThenElse(Expr<T>, Box<Command<T>>, Box<Command<T>>),
    Skip,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command<T = ()> {
    pub kind: CommandKind<T>,
    /// Where the command is in the source, if it was parsed from source.
    pub loc: Option<Loc>,
}

impl<T> Command<T> {
    /// A command with no source location.
    pub fn new(kind: CommandKind<T>) -> Self {
        Self { kind, loc: None }
    }

    pub fn inner_kind(&self) -> &CommandKind<T> {
        &self.kind
    }

    /// Where the command is in the source, if it was parsed from source.
    pub fn source_loc(&self) -> Option<&Loc> {
        self.loc.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSet<T = ()> {
    pub on_allow: Box<Command<T>>,
    pub on_deny: Box<Command<T>>,
}

impl<T> CommandSet<T> {
    pub fn new() -> Self {
        Self {
            on_allow: Box::new(Command::new(CommandKind::Skip)),
            on_deny: Box::new(Command::new(CommandKind::Skip)),
        }
    }
}

impl<T> Default for CommandSet<T> {
    fn default() -> Self {
        Self::new()
    }
}

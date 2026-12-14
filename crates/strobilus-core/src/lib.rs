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

use crate::ast::{CommandSet, lower_command_set};

pub mod ast;
pub mod authorizer;
pub mod entities;
pub mod interpreter;
pub mod parser;
pub mod validator;

pub fn parse_obligations(path: &str) -> Result<CommandSet, Box<dyn std::error::Error + '_>> {
    let cst = parser::parse_command_set(path)?;
    let ast = lower_command_set(cst)?;
    Ok(ast)
}

/// Displays an error followed by its chain of sources. Cedar errors often
/// keep their details in `source()`; Strobilus errors include them in their
/// own message instead.
pub(crate) struct DisplayChain<'a>(pub(crate) &'a (dyn std::error::Error + 'static));

impl fmt::Display for DisplayChain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        let mut source = self.0.source();
        while let Some(error) = source {
            write!(f, ": {error}")?;
            source = error.source();
        }
        Ok(())
    }
}

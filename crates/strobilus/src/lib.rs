/*
 * Copyright Cedar Contributors
 * Modified by Cybersecurity Lab, University of Udine or its affiliates. All Rights Reserved.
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

// Vendored from Cedar, see the header of `api.rs`. Upstream formatting is
// kept so the files stay diffable against upstream. The allowed lints are
// either allowed upstream too (`large_enum_variant`), newer than the clippy
// Cedar 4.5.0 was checked with, or about upstream items Strobilus does not
// re-export (`dead_code`).
#[rustfmt::skip]
#[allow(
    dead_code,
    clippy::doc_overindented_list_items,
    clippy::large_enum_variant,
    clippy::question_mark
)]
mod api;
pub use api::*;

#[cfg(feature = "concurrent")]
mod concurrent;
#[cfg(feature = "concurrent")]
pub use concurrent::{OptimisticAuthorizer, PessimisticAuthorizer};

pub use strobilus_core::ast::CommandSet;
use strobilus_core::authorizer;
pub use strobilus_core::authorizer::ObligationError;
pub use strobilus_core::entities::EntityStoreError;
pub use strobilus_core::interpreter::{CommandName, ExecutionError, ExpectedType};
use strobilus_core::validator;
pub use strobilus_core::validator::{
    StrobilusTypeError, StrobilusTypeWarning, StrobilusValidationResult,
};

/// Typechecks obligations against a schema before they run, following the
/// type system of the Lean formalization (`Strobilus/Validation`). There,
/// a well-typed obligation, run on a request and entities that conform to
/// the schema, fails only on a missing entity, an extension function error
/// or an integer overflow (`validation_is_sound`). The Rust entity store
/// can also reject updates that Lean has no counterpart for, such as an
/// `addParent` that creates a cycle.
///
/// [`validate`](Self::validate) typechecks the `on allow` and the `on deny`
/// obligation separately, each starting from no known attributes, in every
/// request environment of the schema (every principal type, action and
/// resource type that an action applies to). Expressions are typed by
/// Cedar's strict validator, so an attribute access must be guarded by
/// `has` when the attribute is optional, for instance. Commands also update
/// what is known: `updateAttribute(e, "a", v)` makes `e.a` safe to read
/// afterwards, while `removeAttribute`, `addParent`, `removeParent`,
/// `updateEntity` and `removeEntity` forget what they may invalidate.
///
/// The Lean rules are stricter than Cedar in a few places:
/// - the value given to an attribute must have exactly the type that the
///   schema declares, without subtyping. The literals `true` and `false`
///   have the types `True` and `False`, so `updateAttribute(principal,
///   "active", true)` is rejected when `active` is a `Bool`;
/// - in `updateEntity(uid, attrs, parents)`, `attrs` must give every
///   required attribute and only declared attributes, with exactly their
///   types and the same optionality. The attributes of a record literal are
///   required, so a record literal cannot set an optional attribute;
///   `parents` must be a set literal `[...]` of entities of parent types;
/// - when an `if` condition is always true (or always false), the branch
///   that never runs is not typechecked; a warning reports it.
///
/// Expression types come from Cedar's typechecker, which is not identical to
/// Lean `typeOf`, so the result can differ from Lean's in both directions.
/// Known cases:
/// - Cedar types `==` between two non-entity literals, such as `"a" == "a"`
///   or `1 == 2`, as `Bool`, where Lean infers `True` or `False`. With exact
///   type equality, `updateAttribute(principal, "active", "a" == "a")` is
///   accepted here and rejected by Lean; an `if` on such a condition
///   typechecks both branches here and only one in Lean.
/// - Cedar resolves `action == Action::"read"` in each request environment,
///   giving `True` or `False`, where Lean infers `Bool` for obligations. So
///   `updateAttribute(principal, "active", action == Action::"read")` is
///   rejected here and accepted by Lean, and an `if` on such a condition
///   typechecks only the branch that can run in that environment.
///
/// These cases change how precise a type is, not whether a value conforms
/// to it, but an obligation that only this validator accepts is outside what
/// `validation_is_sound` covers.
///
/// As in Lean, a schema without request environments (no action applies to
/// a principal type and a resource type) makes every obligation valid.
/// Policies are not checked: validate them with [`Validator`].
///
/// # Examples
///
/// ```
/// use strobilus::{Schema, StrobilusTypeError, StrobilusValidator, parse_obligations};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let (schema, _warnings) = Schema::from_cedarschema_str(
///     r#"
///     entity User { counter: Long, active: Bool, nickname?: String };
///     entity Document;
///     action read appliesTo { principal: [User], resource: [Document] };
///     "#,
/// )?;
///
/// let obligations = parse_obligations(
///     r#"on allow {
///         updateAttribute(principal, "counter", principal.counter + 1);
///         if (principal has nickname) then {
///             removeAttribute(principal, "nickname");
///         }
///     }"#,
/// )?;
/// assert!(StrobilusValidator::new(obligations, schema.clone()).validate().is_valid());
///
/// let obligations = parse_obligations(
///     r#"on allow { updateAttribute(principal, "active", true); }"#,
/// )?;
/// let result = StrobilusValidator::new(obligations, schema).validate();
/// assert!(matches!(
///     result.errors(),
///     [StrobilusTypeError::AttributeTypeMismatch { .. }]
/// ));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct StrobilusValidator(validator::Validator);

impl StrobilusValidator {
    /// A validator for `commands` against `schema`.
    pub fn new(commands: CommandSet, schema: Schema) -> Self {
        Self(validator::Validator::new(commands, schema.0))
    }

    /// Typechecks the obligations. The errors and warnings of the result
    /// are deduplicated over request environments and sorted by source
    /// location; the obligations are well-typed if
    /// [`StrobilusValidationResult::is_valid`] holds.
    pub fn validate(&self) -> StrobilusValidationResult {
        self.0.validate()
    }
}

/// Authorizer object, which provides responses to authorization queries
#[derive(Debug, Clone)]
pub struct StrobilusAuthorizer(authorizer::Authorizer);

impl StrobilusAuthorizer {
    pub fn new(policies: PolicySet, commands: CommandSet, entities: Entities) -> Self {
        Self(authorizer::Authorizer::new(
            policies.ast,
            commands,
            entities.0,
        ))
    }

    pub fn entities(self) -> Entities {
        Entities(self.0.into_entities())
    }

    /// Dump an `Entities` object into an in-memory JSON object.
    ///
    /// The resulting JSON will be suitable for parsing in via
    /// `from_json_*`, and will be parse-able even with no `Schema`.
    ///
    /// To read an `Entities` object from JSON, use
    /// [`Entities::from_json_file`], [`Entities::from_json_value`], or [`Entities::from_json_str`].
    pub fn to_json_value(&self) -> Result<serde_json::Value, Box<entities_errors::EntitiesError>> {
        self.0.entities().to_json_value().map_err(Box::new)
    }

    /// Answers `request` with Cedar's decision, then runs the `on allow` or
    /// `on deny` obligation for that decision on the entity store.
    ///
    /// The obligation runs on a copy of the store, which replaces the store
    /// only if the whole obligation succeeds. While it runs, the store also
    /// contains `Justification::"Permits"` and `Justification::"Forbids"`,
    /// whose `satisfied` and `unsatisfied` attributes list the
    /// `@strobilus_id` annotations of the permit (respectively forbid)
    /// policies that were and were not satisfied.
    ///
    /// # Errors
    ///
    /// Returns an [`ObligationError`] if the obligation fails. The entity
    /// store is then exactly as it was before the request, and
    /// [`ObligationError::decision`] still gives Cedar's decision.
    ///
    /// A policy enforcement point must not grant access when this method
    /// returns `Err`, even if that decision is [`Decision::Allow`]. Using `?`
    /// on the result fails closed.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::str::FromStr;
    /// use strobilus::{
    ///     Context, Decision, Entities, EntityUid, PolicySet, Request, StrobilusAuthorizer,
    ///     parse_obligations,
    /// };
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let policies = PolicySet::from_str("permit(principal, action, resource);")?;
    /// let entities = Entities::from_json_str(
    ///     r#"[{"uid": {"type": "User", "id": "alice"}, "attrs": {"visits": 0}, "parents": []}]"#,
    ///     None,
    /// )?;
    /// let obligations = parse_obligations(
    ///     r#"on allow { updateAttribute(principal, "visits", principal.visits + 1); }"#,
    /// )?;
    /// let mut authorizer = StrobilusAuthorizer::new(policies, obligations, entities);
    ///
    /// let request = |user: &str| {
    ///     Request::new(
    ///         EntityUid::from_str(&format!(r#"User::"{user}""#))?,
    ///         EntityUid::from_str(r#"Action::"view""#)?,
    ///         EntityUid::from_str(r#"Page::"home""#)?,
    ///         Context::empty(),
    ///         None,
    ///     )
    ///     .map_err(Box::<dyn std::error::Error>::from)
    /// };
    ///
    /// // The obligation succeeds: `alice` now has one visit.
    /// assert_eq!(authorizer.is_authorized(request("alice")?)?, Decision::Allow);
    ///
    /// // Cedar allows `bob`, but he is not in the store, so the obligation
    /// // fails: the store is unchanged and access must be denied.
    /// let error = authorizer.is_authorized(request("bob")?).unwrap_err();
    /// assert_eq!(error.decision(), Decision::Allow);
    /// # Ok(())
    /// # }
    /// ```
    pub fn is_authorized(&mut self, request: Request) -> Result<Decision, ObligationError> {
        self.0.is_authorized(&request.0)
    }
}

/// Generates an empty `CommandSet`.
pub fn empty_obligations() -> CommandSet {
    CommandSet::new()
}

/// Parse a `CommandSet` from a provided string.
pub fn parse_obligations(obligations: &str) -> Result<CommandSet, Box<dyn std::error::Error>> {
    strobilus_core::parse_obligations(obligations).map_err(|e| {
        format!(
            "Failed to parse obligations from string {}: {}",
            obligations, e
        )
        .into()
    })
}

/// Parse a `CommandSet` from a path's file
pub fn parse_obligations_file(path: &str) -> Result<CommandSet, Box<dyn std::error::Error>> {
    match std::fs::read_to_string(path) {
        Ok(text) => strobilus_core::parse_obligations(&text)
            .map_err(|e| format!("Failed to parse obligations from {}: {}", path, e).into()),
        Err(e) => Err(Box::new(e)),
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    const ENTITIES: &str = r#"[
        { "uid": { "type": "User", "id": "alice" }, "attrs": { "counter": 1 }, "parents": [] }
    ]"#;

    fn authorizer(policies: &str, obligations: &str) -> StrobilusAuthorizer {
        StrobilusAuthorizer::new(
            PolicySet::from_str(policies).expect("valid policies"),
            parse_obligations(obligations).expect("valid obligations"),
            Entities::from_json_str(ENTITIES, None).expect("valid entities"),
        )
    }

    fn request() -> Request {
        Request::new(
            r#"User::"alice""#.parse().expect("valid UID"),
            r#"Action::"read""#.parse().expect("valid UID"),
            r#"Document::"doc""#.parse().expect("valid UID"),
            Context::empty(),
            None,
        )
        .expect("valid request")
    }

    fn store(authorizer: &StrobilusAuthorizer) -> serde_json::Value {
        authorizer.to_json_value().expect("serializable store")
    }

    #[test]
    fn is_authorized_returns_the_decision_and_commits_the_obligation() {
        let mut authorizer = authorizer(
            "permit(principal, action, resource);",
            r#"on allow { updateAttribute(principal, "counter", principal.counter - 1); }"#,
        );

        assert_eq!(
            authorizer
                .is_authorized(request())
                .expect("obligation succeeds"),
            Decision::Allow
        );
        assert_eq!(store(&authorizer)[0]["attrs"]["counter"], 0);
    }

    #[test]
    fn is_authorized_error_keeps_the_decision_and_the_store() {
        let mut authorizer = authorizer(
            "permit(principal, action, resource);",
            r#"on allow {
                updateAttribute(principal, "counter", 0);
                updateAttribute(resource, "read", true);
            }"#,
        );
        let before = store(&authorizer);

        let error = authorizer
            .is_authorized(request())
            .expect_err("`resource` does not exist");

        assert_eq!(error.decision(), Decision::Allow);
        assert!(matches!(
            error.error(),
            ExecutionError::EntityDoesNotExist {
                command: CommandName::UpdateAttribute,
                ..
            }
        ));
        assert_eq!(store(&authorizer), before);
    }

    #[test]
    fn is_authorized_runs_the_on_deny_obligation() {
        let mut authorizer = authorizer(
            "forbid(principal, action, resource);",
            r#"on deny { updateAttribute(principal, "counter", 0); }"#,
        );

        assert_eq!(
            authorizer
                .is_authorized(request())
                .expect("obligation succeeds"),
            Decision::Deny
        );
        assert_eq!(store(&authorizer)[0]["attrs"]["counter"], 0);
    }
}

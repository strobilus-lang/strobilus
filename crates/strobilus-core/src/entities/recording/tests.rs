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

//! Read sets as recorded by the Cedar fork (`read-set` feature) and by
//! [`RecordingStore`].

use std::collections::{BTreeMap, HashSet};

use cedar_policy_core::ast::{EntityUID, Value};

use super::{RecordingStore, StoreOp};
use crate::{
    entities::{BasicEntityStore, EntityStore},
    interpreter::tests::{entities, snapshot},
};

const ALICE: &str = r#"User::"alice""#;
const GHOST: &str = r#"User::"ghost""#;
const STAFF: &str = r#"Group::"staff""#;
const ALL: &str = r#"Group::"all""#;
const DOC: &str = r#"Document::"doc""#;
const PERMITS: &str = r#"Justification::"Permits""#;

fn uid(uid: &str) -> EntityUID {
    uid.parse().expect("valid entity UID")
}

fn uids(list: &[&str]) -> HashSet<EntityUID> {
    list.iter().map(|entry| uid(entry)).collect()
}

fn store() -> BasicEntityStore {
    BasicEntityStore::new(entities())
}

#[test]
fn entities_record_every_lookup() {
    let entities = entities();
    assert!(entities.extract_read_set().is_empty());

    let _ = entities.entity(&uid(ALICE));
    let _ = entities.entity(&uid(GHOST));

    assert_eq!(entities.extract_read_set(), uids(&[ALICE, GHOST]));
    // Extracting does not empty the read set.
    assert_eq!(entities.extract_read_set(), uids(&[ALICE, GHOST]));
    entities.empty_read_set();
    assert!(entities.extract_read_set().is_empty());
}

#[test]
fn entities_read_set_is_not_part_of_the_value() {
    let entities = entities();
    let _ = entities.entity(&uid(ALICE));

    let copy = entities.clone();

    assert!(copy.extract_read_set().is_empty());
    assert_eq!(copy, entities);
    assert_eq!(entities.extract_read_set(), uids(&[ALICE]));
}

#[test]
fn store_operations_keep_the_read_set() {
    let store = store();
    let _ = store.entities().entity(&uid(DOC));

    let store = store
        .update_attribute(&uid(ALICE), "counter".into(), Value::from(0_i64))
        .expect("alice exists");

    assert_eq!(store.entities().extract_read_set(), uids(&[DOC, ALICE]));
}

#[test]
fn lookups_before_recording_are_all_recorded() {
    let store = store();
    let _ = store.entities().entity(&uid(ALICE));
    let _ = store.entities().entity(&uid(PERMITS));

    let transaction = RecordingStore::new(store, [uid(PERMITS)]).finish();

    assert_eq!(transaction.read_set, uids(&[ALICE, STAFF, ALL, PERMITS]));
    assert!(transaction.ops.is_empty());
}

#[test]
fn lookups_are_recorded_with_the_ancestors_they_saw() {
    let recording = RecordingStore::new(store(), []);
    let _ = recording.entities().entity(&uid(ALICE));

    let transaction = recording
        .remove_parent(&uid(ALICE), &uid(STAFF))
        .expect("alice exists")
        .finish();

    // Alice has no ancestors any more, but had them when she was looked up.
    assert_eq!(transaction.read_set, uids(&[ALICE, STAFF, ALL]));
}

#[test]
fn lookups_of_local_entities_are_not_recorded() {
    let recording = RecordingStore::new(store(), [uid(PERMITS)]);
    let recording = recording
        .update_entity(uid(PERMITS), BTreeMap::new(), HashSet::from([uid(STAFF)]))
        .expect("valid entity");
    let _ = recording.entities().entity(&uid(PERMITS));

    let transaction = recording
        .remove_entity(&uid(PERMITS))
        .expect("removal succeeds")
        .finish();

    // The ancestors of a local entity come from other entities.
    assert_eq!(transaction.read_set, uids(&[STAFF, ALL]));
}

#[test]
fn operations_are_recorded_with_the_entities_they_write() {
    let transaction = RecordingStore::new(store(), [])
        .update_attribute(&uid(ALICE), "counter".into(), Value::from(0_i64))
        .expect("alice exists")
        .remove_entity(&uid(ALL))
        .expect("removal succeeds")
        .finish();

    assert!(matches!(
        transaction.ops.as_slice(),
        [
            StoreOp::UpdateAttribute { uid: a, .. },
            StoreOp::RemoveEntity { uid: b },
        ] if *a == uid(ALICE) && *b == uid(ALL)
    ));
    // Removing `Group::"all"` also removes it from the parents of its child
    // `Group::"staff"`; `User::"alice"` only loses it as an ancestor.
    assert_eq!(transaction.written, uids(&[ALICE, ALL, STAFF]));
}

#[test]
fn replaying_the_operations_reproduces_the_working_copy() {
    let transaction = RecordingStore::new(store(), [])
        .update_attribute(&uid(ALICE), "counter".into(), Value::from(0_i64))
        .expect("alice exists")
        .add_parent(&uid(DOC), uid(STAFF))
        .expect("doc exists")
        .remove_entity(&uid(STAFF))
        .expect("removal succeeds")
        .remove_attribute(&uid(ALICE), "name")
        .expect("alice exists")
        .finish();

    let mut written = HashSet::new();
    let mut replayed = store();
    for op in &transaction.ops {
        replayed = op.apply(replayed, &mut written).expect("replay succeeds");
    }

    assert_eq!(
        snapshot(replayed.entities()),
        snapshot(transaction.store.entities())
    );
    assert_eq!(written, transaction.written);
}

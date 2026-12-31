//! Who looks at one database gets its captures, and none of another database of the same server.
use super::*;
use crate::{
    delivery::{contract::Contract, evidence::range_id_for, range::RangeManifest},
    original_projection::test_support::{Capture, Dataset, Domain},
};
use culprit_model::{CaptureIdentity, CaptureRevision, DatabaseIdentity, EngineId};
use culprit_protocol::{CollectionTarget, PublishedResourcePosition};
use std::sync::Arc;

fn database(name: &str) -> CollectionTarget {
    DatabaseIdentity::server(EngineId::from_static("test-owner"), name, "db.example", 5432, None).into()
}

fn capture_of(target: CollectionTarget) -> CommittedRange<Domain> {
    let contract = Contract::new("pipeline".into(), "shard".into(), "test:warehouse".into(), "a".repeat(64)).unwrap();
    let revision = CaptureRevision { outbox_id: "outbox".into(), sequence: "1".into(), owner_epoch: "1".into() };
    let capture = CaptureIdentity { observation_id: "observation".into(), revision: Some(revision) };
    let mut source = Capture::snapshot(Dataset::Tables, 1).source;
    source.context.target = target;
    let manifest = RangeManifest {
        range_id: range_id_for(&contract, &capture).unwrap(),
        capture_manifest_sha256: "b".repeat(64),
        contract,
        capture,
        investigation: None,
        reference_coverage: Default::default(),
        collected_from: source.context.observed_from.clone(),
        collected_until: source.context.observed_until.clone(),
        source,
        source_queries: 1,
        read_metrics: None,
        batches: vec![],
        advances: vec![],
        partial: None,
    };
    CommittedRange::acknowledged(Arc::new(manifest), "c".repeat(64), "d".repeat(64))
}

/// What the warehouse says about a capture when nothing is wrong with it.
fn hint_of(range: &CommittedRange<Domain>) -> PublishedResourceHint {
    let manifest = range.manifest();
    let target = Domain::target(&manifest.source).unwrap();
    PublishedResourceHint {
        database: IncidentDatabaseSelector::of(target).unwrap(),
        interval: None,
        position: PublishedResourcePosition {
            resource_id: target.telemetry_id().unwrap(),
            source_id: Domain::captured_range(&manifest.source).unwrap().scope_id,
            range_id: manifest.range_id.clone(),
        },
        logical_source_id: Domain::logical_source_id(&manifest.source).unwrap(),
        manifest_sha256: range.manifest_digest().into(),
        collected_from: manifest.collected_from.clone(),
        collected_until: manifest.collected_until.clone(),
        log: None,
    }
}

#[test]
fn a_capture_belongs_to_its_own_database_and_to_no_other_of_the_server() {
    let [orders, billing] = ["orders", "billing"].map(|name| capture_of(database(name)));
    let is_of = |hint: &PublishedResourceHint, range| matches_resource_hint(hint, range).unwrap();
    assert!(is_of(&hint_of(&orders), &orders));
    assert!(is_of(&hint_of(&billing), &billing));
    assert!(!is_of(&hint_of(&orders), &billing));
    // The rest of the row is right, and only its database is another one.
    let of_another = PublishedResourceHint { database: hint_of(&billing).database, ..hint_of(&orders) };
    assert!(!is_of(&of_another, &orders));
    let of_nobody = PublishedResourceHint { database: None, ..hint_of(&orders) };
    assert!(!is_of(&of_nobody, &orders));
}

#[test]
fn each_other_field_of_a_hint_has_to_agree_with_the_original_too() {
    let orders = capture_of(database("orders"));
    let edits: [fn(&mut PublishedResourceHint); 5] = [
        |hint| hint.position.range_id = "0".repeat(64),
        |hint| hint.position.resource_id = "0".repeat(64),
        |hint| hint.position.source_id = "0".repeat(64),
        |hint| hint.logical_source_id = "0".repeat(64),
        |hint| hint.manifest_sha256 = "0".repeat(64),
    ];
    for (field, edit) in edits.into_iter().enumerate() {
        let mut hint = hint_of(&orders);
        edit(&mut hint);
        assert!(!matches_resource_hint(&hint, &orders).unwrap(), "field {field}");
    }
}

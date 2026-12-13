use super::{
    MemoryClerkEvidence, NativeCounterSet, NativeReadContext, Snapshot, StateSourceCoverage, explain, explain_snapshot,
};
use crate::telemetry::*;
use culprit_model::coverage::SourceState;
use culprit_model::{DatabaseIdentity, MeasurementScope};
use culprit_model::{
    identity::NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample},
    plan::digest,
};
use culprit_mssql::resources::MSSQL_MEMORY_CLERK_OBJECT as MEMORY_CLERK_NATIVE_OBJECT;
use culprit_mssql::resources::memory_clerks::report::{MemoryClerkEntry, MemoryClerkField};
use culprit_protocol::SourcePartition;
use std::collections::BTreeMap;

fn sample(node: i16) -> NativeCounterSet {
    let name = "private clerk name";
    NativeCounterSet {
        identity: NativeIdentity::new("MEMORYCLERK_SQLBUFFERPOOL")
            .qualified("native_object", MEMORY_CLERK_NATIVE_OBJECT)
            .qualified("memory_node_id", node.to_string())
            .qualified("name_sha256", digest(name.as_bytes())),
        scope: MeasurementScope::Server,
        counters: vec![
            NativeCounterSample::gauge(
                "clerk_count",
                2,
                CounterUnit::Count,
                MeasurementScope::Server,
                MEMORY_CLERK_NATIVE_OBJECT,
                "COUNT_BIG(*)",
            ),
            NativeCounterSample::gauge(
                "pages_kb",
                9_007_199_254_740_993,
                CounterUnit::Kibibytes,
                MeasurementScope::Server,
                MEMORY_CLERK_NATIVE_OBJECT,
                "pages_kb",
            ),
            NativeCounterSample::gauge(
                "virtual_memory_reserved_kb",
                1_024,
                CounterUnit::Kibibytes,
                MeasurementScope::Server,
                MEMORY_CLERK_NATIVE_OBJECT,
                "virtual_memory_reserved_kb",
            ),
            NativeCounterSample::gauge(
                "virtual_memory_committed_kb",
                512,
                CounterUnit::Kibibytes,
                MeasurementScope::Server,
                MEMORY_CLERK_NATIVE_OBJECT,
                "virtual_memory_committed_kb",
            ),
            NativeCounterSample::gauge(
                "awe_allocated_kb",
                0,
                CounterUnit::Kibibytes,
                MeasurementScope::Server,
                MEMORY_CLERK_NATIVE_OBJECT,
                "awe_allocated_kb",
            ),
            NativeCounterSample::gauge(
                "minimum_page_size_in_bytes",
                8_192,
                CounterUnit::Bytes,
                MeasurementScope::Server,
                MEMORY_CLERK_NATIVE_OBJECT,
                "page_size_in_bytes",
            ),
            NativeCounterSample::gauge(
                "maximum_page_size_in_bytes",
                8_192,
                CounterUnit::Bytes,
                MeasurementScope::Server,
                MEMORY_CLERK_NATIVE_OBJECT,
                "page_size_in_bytes",
            ),
        ],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: BTreeMap::from([
            ("type".into(), "MEMORYCLERK_SQLBUFFERPOOL".into()),
            ("name".into(), name.into()),
            ("memory_node_id".into(), node.to_string()),
            ("aggregation".into(), "clerk-type-name-and-memory-node".into()),
        ]),
    }
}

fn context() -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "app",
            "fixture.invalid",
            1433,
            None,
        )
        .into(),
        partition: SourcePartition::Target,
        database_writable: None,
        observed_from: "2026-11-18T12:00:00.000000001Z".into(),
        observed_until: "2026-11-18T12:00:00.000000009Z".into(),
    }
}

fn observation(sample: NativeCounterSet) -> crate::Observation {
    crate::Observation::sample(
        crate::source_id::MEMORY_CLERKS,
        sample.key().unwrap(),
        crate::ObservationBody::CounterSet(Box::new(sample)),
    )
}

fn field<'a>(entry: &'a MemoryClerkEntry, key: &str) -> &'a MemoryClerkField {
    entry.fields.iter().find(|field| field.key == key).unwrap()
}

#[test]
fn body_and_native_source_bindings_cannot_be_replaced() {
    let context = context();
    let coverage = StateSourceCoverage::collected(crate::source_id::MEMORY_CLERKS.into(), 1);
    let mut row = observation(sample(0));
    row.source = "another native source".into();
    assert!(
        explain(MemoryClerkEvidence::Captured {
            context: &context,
            coverage: &coverage,
            observations: &[&row],
            read_complete: true
        })
        .is_err()
    );
    row.source = coverage.source.clone().into();
    row.key = digest(b"a substituted row key");
    assert!(
        explain(MemoryClerkEvidence::Captured {
            context: &context,
            coverage: &coverage,
            observations: &[&row],
            read_complete: true
        })
        .is_err()
    );
    let row = observation(sample(0));
    let mut wrong = coverage.clone();
    wrong.source = "another declared source".into();
    assert!(
        explain(MemoryClerkEvidence::Captured {
            context: &context,
            coverage: &wrong,
            observations: &[&row],
            read_complete: true
        })
        .is_err()
    );
}

fn snapshot() -> Snapshot {
    serde_json::from_str(include_str!("../../../../../../../fixtures/mssql-demo.json")).unwrap()
}

#[test]
fn snapshot_context_stays_unknown_and_bad_raw_input_produces_an_explicit_pipeline_gap() {
    let mut snapshot = snapshot();
    snapshot.pressure.get_or_insert_with(Default::default).native.resource_counters = Some(vec![sample(0)]);
    let report = explain_snapshot(&snapshot).unwrap().unwrap();
    assert!(report.context.is_none());
    assert!(report.native_source.is_none());
    assert!(report.native_rows.is_none());
    assert!(report.read_complete.is_none());
    assert_eq!(report.entries.len(), 1);
    let pressure = snapshot.pressure.as_mut().unwrap();
    pressure.native.resource_counters.as_mut().unwrap()[0].counters[1].unit = CounterUnit::Bytes;
    let report = {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(report.sections.memory_clerks().is_none());
    assert!(
        report
            .snapshot
            .sources
            .iter()
            .any(|source| source.source == crate::source_id::MEMORY_CLERKS && source.state == SourceState::Unavailable)
    );
}

#[test]
fn sharing_withholds_clerk_labels_but_keeps_an_explicit_repeatable_gap() {
    let mut original = snapshot();
    original.pressure.get_or_insert_with(Default::default).native.resource_counters = Some(vec![sample(0)]);
    let shared = {
        let snapshot: &crate::SnapshotDraft = &original;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        crate::redact::redact_snapshot_in(&crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap()).unwrap()
    };
    assert!(!serde_json::to_string(&shared).unwrap().contains("private clerk name"));
    let report = explain_snapshot(&shared).unwrap().unwrap();
    assert_eq!(report.source_state, Some(SourceState::Unavailable));
    assert_eq!(report.observed_rows, 0);
    assert!(report.entries.is_empty());
    let again = {
        let snapshot: &crate::SnapshotDraft = &shared;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        crate::redact::redact_snapshot_in(&crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap()).unwrap()
    };
    let report = explain_snapshot(&again).unwrap().unwrap();
    assert_eq!(report.source_state, Some(SourceState::Unavailable));
    assert!(report.source_reason.is_some());
    assert_eq!(
        original.pressure.as_ref().unwrap().native.resource_counters.as_ref().unwrap()[0].properties["name"],
        "private clerk name"
    );
}

mod captured;

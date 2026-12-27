use crate::SnapshotDraft as Snapshot;
use crate::telemetry::*;
use crate::test_support::{recorded_labels, scanned_labels};
use culprit_model::coverage::{SourceState, StateSourceCoverage};
use culprit_model::{DatabaseIdentity, MeasurementScope, SectionStatus};
use culprit_model::{
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::digest,
    time::SourceContinuity,
};
use culprit_mssql::own_reports::MssqlReportKind;
use culprit_mssql::resources::MSSQL_MEMORY_CLERK_OBJECT as MEMORY_CLERK_NATIVE_OBJECT;
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};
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
        culprit_mssql::read_sources::resources::MEMORY_CLERKS.id,
        sample.key().unwrap(),
        crate::ObservationBody::CounterSet(Box::new(sample)),
    )
}

fn source(sources: Vec<StateSourceCoverage>) -> CollectionDescription {
    let resource = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("original-private-clerk-namespace"),
        native: NativeIdentity::new("original-private-clerk-instance"),
    };
    CollectionDescription {
        target: CollectionTarget::Shared(resource.clone()),
        partition: SourcePartition::InstanceLocal {
            member: Some(resource),
            epoch: Some("original-native-process".into()),
        },
        source: "original-operational-reader".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: context().observed_from,
            observed_until: context().observed_until,
            records: sources.iter().map(|source| source.records).sum(),
            sources,
        }),
    }
}

#[test]
fn body_and_native_source_bindings_cannot_be_replaced() {
    let explain = |coverage: &StateSourceCoverage, row: &crate::Observation| {
        recorded_labels(MssqlReportKind::MemoryClerks, &source(vec![coverage.clone()]), [row], true)
    };
    let coverage = StateSourceCoverage::collected(culprit_mssql::read_sources::resources::MEMORY_CLERKS.id.into(), 1);
    let mut row = observation(sample(0));
    assert_eq!(explain(&coverage, &row).unwrap().body.entries.len(), 1);
    row.source = "another native source".into();
    assert!(explain(&coverage, &row).is_err());
    row.source = coverage.source.clone().into();
    row.key = digest(b"a substituted row key");
    assert!(explain(&coverage, &row).is_err());
    let mut wrong = coverage.clone();
    wrong.source = "another declared source".into();
    assert!(explain(&wrong, &observation(sample(0))).is_err());
}

fn snapshot() -> Snapshot {
    serde_json::from_str(include_str!("../../../../../../../fixtures/mssql-demo.json")).unwrap()
}

#[test]
fn snapshot_context_stays_unknown_and_bad_raw_input_produces_an_explicit_pipeline_gap() {
    let mut snapshot = snapshot();
    snapshot.pressure.get_or_insert_with(Default::default).native.resource_counters = Some(vec![sample(0)]);
    let report = scanned_labels(MssqlReportKind::MemoryClerks, &snapshot).unwrap().unwrap();
    for unknown in ["observed_from", "observed_until", "source_rows"] {
        assert!(report.value(unknown).is_none(), "{unknown}");
    }
    assert_eq!(report.body.entries.len(), 1);
    let pressure = snapshot.pressure.as_mut().unwrap();
    pressure.native.resource_counters.as_mut().unwrap()[0].counters[1].unit = CounterUnit::Bytes;
    let report = {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(report.sections.section("memory_clerks").unwrap().header.status, SectionStatus::Unavailable);
    assert!(
        report
            .snapshot
            .sources
            .iter()
            .any(|source| source.source == culprit_mssql::read_sources::resources::MEMORY_CLERKS.id
                && source.state == SourceState::Unavailable)
    );
}

#[test]
fn a_shared_scan_names_its_memory_clerks() {
    let mut original = snapshot();
    original.pressure.get_or_insert_with(Default::default).native.resource_counters = Some(vec![sample(0)]);
    let section = |snapshot| {
        serde_json::to_value(scanned_labels(MssqlReportKind::MemoryClerks, snapshot).unwrap().unwrap()).unwrap()
    };
    let shared = crate::test_support::shared(&original);
    assert!(section(&shared).to_string().contains("private clerk name"));
    assert_eq!(section(&shared), section(&original));
}

mod captured;

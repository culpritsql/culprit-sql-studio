use crate::analysis::checks::test_own_run;
use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_model::Counter;
use culprit_model::coverage::StateSourceCoverage;
use culprit_model::resources::SpaceUsage;
use culprit_model::{
    FileKind,
    resources::{FileScope, StoragePointRef},
    t,
};
use culprit_mssql::pressure_checks::storage_capacity::{
    CAPACITY_ATTENTION_PERCENT, CAPACITY_WARNING_PERCENT, DECLARATION,
};
use culprit_mssql::resources::space::read::{StoragePoint, StorageSample};
use culprit_mssql::resources::space::{MssqlOperationalSpace, StoragePopulation};
use culprit_protocol::ObservationReadContext;

fn findings(snapshot: &Snapshot) -> Vec<Finding> {
    test_own_run(&DECLARATION, snapshot)
}
use crate::telemetry::*;

fn snapshot(total: u64, used: u64) -> Snapshot {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/storage.native.json")))
            .unwrap();
    let mut native: MssqlOperationalSpace = serde_json::from_value(fixture["space"].clone()).unwrap();
    native.total_bytes = Some(Counter::new(total));
    native.used_bytes = Some(Counter::new(used));
    native.growth_enabled = Some(false);
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    snapshot.server.database = "sample".into();
    let identity = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "sample",
        "fixture.invalid",
        1433,
        None,
    );
    snapshot.bind_identity(identity.clone());
    snapshot.sources.clear();
    snapshot.observations.clear();
    snapshot.push_space(SpaceUsage {
        origin: Some(StoragePointRef { source: crate::source_id::FILE_CAPACITY.into(), key: "filegroup:1".into() }),
        name: "native allocation".into(),
        kind: native.kind,
        scope: native.scope,
        total_bytes: total as f64,
        used_bytes: used as f64,
        parts: Vec::new(),
        growth_enabled: native.growth_enabled,
        limit_bytes: None,
        reuse_wait: None,
    });
    culprit_mssql::facts::scan::set_storage_read(
        &mut snapshot,
        Some(Box::new(StorageRead {
            target: identity.into(),
            context: ObservationReadContext::Collector {
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
            },
            sources: vec![StateSourceCoverage::collected(crate::source_id::FILE_CAPACITY.into(), 1)],
            observations: vec![StorageSample {
                source: crate::source_id::FILE_CAPACITY.into(),
                key: "filegroup:1".into(),
                body: StoragePoint::OperationalSpace(native),
            }],
            read_complete: true,
        })),
    )
    .unwrap();
    snapshot
}

#[test]
fn exact_native_thresholds_do_not_round_large_allocations_into_a_warning_or_attention() {
    const TOTAL: u64 = 900_719_925_474_099_200;
    let warning = TOTAL / 100 * u64::from(CAPACITY_WARNING_PERCENT);
    let attention = TOTAL / 100 * u64::from(CAPACITY_ATTENTION_PERCENT);
    assert_eq!((warning - 1) as f64, warning as f64, "the chart projection cannot distinguish this boundary");
    assert!(findings(&snapshot(TOTAL, warning - 1)).is_empty());
    assert_eq!(findings(&snapshot(TOTAL, warning)).len(), 1);
    assert!(!findings(&snapshot(TOTAL, attention - 1))[0].is_actionable());
    assert!(findings(&snapshot(TOTAL, attention))[0].is_actionable());
}

#[test]
fn the_chart_alone_cannot_issue_an_original_allocation_receipt() {
    let mut snapshot = snapshot(1000, 999);
    let measured = findings(&snapshot);
    let origin = snapshot.spaces_mut().next().unwrap().origin.take().unwrap();
    assert_eq!(measured[0].facts.storage_point.as_ref(), Some(&origin));
    assert!(serde_json::to_value(&measured[0]).unwrap()["facts"].get("storage_point").is_none());
    let chart = findings(&snapshot);
    assert_eq!(chart[0].subject.name, measured[0].subject.name);
    assert!(chart[0].facts.storage_point.is_none());
}

#[test]
fn exact_shared_tempdb_occupancy_remains_information_for_the_shared_population() {
    let mut snapshot = snapshot(1000, 999);
    let read = culprit_mssql::facts::scan::storage_read_mut(&mut snapshot).unwrap();
    read.sources[0].source = crate::source_id::TEMP_CAPACITY.into();
    let StoragePoint::OperationalSpace(mut native) = read.observations.remove(0).body else { panic!() };
    native.kind = FileKind::Temp;
    native.scope = FileScope::Server;
    native.population = StoragePopulation::SharedTempdbDataFiles;
    native.database = None;
    native.native_name = None;
    native.growth_enabled = None;
    read.observations.push(StorageSample {
        source: crate::source_id::TEMP_CAPACITY.into(),
        key: "shared-tempdb".into(),
        body: StoragePoint::OperationalSpace(native),
    });
    assert!(read.is_valid());
    let projected = read.projected_spaces().collect();
    snapshot.set_spaces(projected);
    let findings = findings(&snapshot);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].summary.contains(&t!("check.storage_capacity.summary.shared")));
    assert!(!findings[0].is_actionable());
}

#[test]
fn missing_foreign_or_conflicting_originals_are_explicit_gaps_and_cannot_reuse_chart_numbers() {
    for change in ["missing", "foreign", "scope", "projection"] {
        let mut snapshot = snapshot(1000, 999);
        match change {
            "missing" => culprit_mssql::facts::scan::set_storage_read(&mut snapshot, None).unwrap(),
            "foreign" => snapshot.spaces_mut().next().unwrap().origin.as_mut().unwrap().key = "filegroup:other".into(),
            "scope" => snapshot.spaces_mut().next().unwrap().scope = FileScope::Server,
            _ => snapshot.spaces_mut().next().unwrap().used_bytes = 1.0,
        }
        let report = {
            let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(!report.findings.iter().any(|finding| finding.check == "storage-capacity"), "{change}");
        assert!(
            report.snapshot.sources.iter().any(|source| {
                source.source == crate::source_id::FILE_CAPACITY
                    && source.state == culprit_model::coverage::SourceState::Unavailable
            }),
            "{change}"
        );
    }
}

#[test]
fn the_previous_storage_fixture_is_refused_when_the_snapshot_keeps_its_old_database_identity() {
    let mut snapshot = snapshot(1000, 999);
    let original: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    snapshot.identity = original.identity;
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    assert_eq!(
        crate::ResolvedSnapshot::resolve(&snapshot, &roster).err(),
        Some(culprit_model::EngineRefusal::InvalidSource),
    );
}

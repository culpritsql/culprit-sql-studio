use super::*;
use culprit_core::telemetry::*;

fn snapshot(total: u64, used: u64) -> Snapshot {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/storage.native.json")))
            .unwrap();
    let mut native: OperationalSpace = serde_json::from_value(fixture["space"].clone()).unwrap();
    native.total_bytes = Some(total.to_string());
    native.used_bytes = Some(used.to_string());
    native.growth_enabled = Some(false);
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    snapshot.server.database = "sample".into();
    let identity = culprit_core::DatabaseIdentity::server(
        culprit_core::engine_ids::MSSQL,
        "sample",
        "fixture.invalid",
        1433,
        None,
    );
    snapshot.bind_identity(identity.clone());
    snapshot.sources.clear();
    snapshot.observations.clear();
    snapshot.push_space(SpaceUsage {
        origin: Some(StoragePointRef {
            source: culprit_core::source_id::FILE_CAPACITY.into(),
            key: "filegroup:1".into(),
        }),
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
    culprit_core::facts::mssql::set_storage_read(
        &mut snapshot,
        Some(Box::new(StorageRead {
            target: identity.into(),
            context: ObservationReadContext::Collector {
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
            },
            sources: vec![StateSourceCoverage::collected(culprit_core::source_id::FILE_CAPACITY.into(), 1)],
            observations: vec![culprit_core::Observation::sample(
                culprit_core::source_id::FILE_CAPACITY,
                "filegroup:1",
                culprit_core::ObservationBody::OperationalSpace(native),
            )],
            read_complete: true,
        })),
    );
    snapshot
}

#[test]
fn exact_native_thresholds_do_not_round_large_allocations_into_a_warning_or_attention() {
    const TOTAL: u64 = 900_719_925_474_099_200;
    let warning = TOTAL / 100 * u64::from(CAPACITY_WARNING_PERCENT);
    let attention = TOTAL / 100 * u64::from(CAPACITY_ATTENTION_PERCENT);
    assert_eq!((warning - 1) as f64, warning as f64, "the chart projection cannot distinguish this boundary");
    assert!(full_spaces(&snapshot(TOTAL, warning - 1)).is_empty());
    assert_eq!(full_spaces(&snapshot(TOTAL, warning)).len(), 1);
    assert!(!full_spaces(&snapshot(TOTAL, attention - 1))[0].actionable);
    assert!(full_spaces(&snapshot(TOTAL, attention))[0].actionable);
}

#[test]
fn exact_shared_tempdb_occupancy_remains_information_for_the_shared_population() {
    let mut snapshot = snapshot(1000, 999);
    let projected = &mut (*snapshot.spaces_mut().next().unwrap());
    projected.kind = FileKind::Temp;
    projected.scope = FileScope::Server;
    projected.origin =
        Some(StoragePointRef { source: culprit_core::source_id::TEMP_CAPACITY.into(), key: "shared-tempdb".into() });
    let read = culprit_core::facts::mssql::storage_read_mut(&mut snapshot).unwrap();
    read.sources[0].source = culprit_core::source_id::TEMP_CAPACITY.into();
    let row = &mut read.observations[0];
    row.source = culprit_core::source_id::TEMP_CAPACITY.into();
    row.key = "shared-tempdb".into();
    let culprit_core::ObservationBody::OperationalSpace(native) = &mut row.body else { panic!() };
    native.kind = FileKind::Temp;
    native.scope = FileScope::Server;
    native.population = StoragePopulation::SharedTempdbDataFiles;
    native.database = None;
    let cases = full_spaces(&snapshot);
    assert_eq!(cases.len(), 1);
    assert!(cases[0].shared);
    assert!(!cases[0].actionable);
}

#[test]
fn missing_foreign_or_conflicting_originals_are_explicit_gaps_and_cannot_reuse_chart_numbers() {
    for change in ["missing", "foreign", "scope", "projection"] {
        let mut snapshot = snapshot(1000, 999);
        match change {
            "missing" => culprit_core::facts::mssql::set_storage_read(&mut snapshot, None),
            "foreign" => snapshot.spaces_mut().next().unwrap().origin.as_mut().unwrap().key = "filegroup:other".into(),
            "scope" => snapshot.spaces_mut().next().unwrap().scope = FileScope::Server,
            _ => snapshot.spaces_mut().next().unwrap().used_bytes = 1.0,
        }
        assert!(full_spaces(&snapshot).is_empty(), "{change}");
        let report = {
            let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(!report.findings.iter().any(|finding| finding.check == "storage-capacity"), "{change}");
        assert!(
            report.snapshot.sources.iter().any(|source| {
                source.source == culprit_core::source_id::FILE_CAPACITY
                    && source.state == culprit_core::SourceState::Unavailable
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
    let roster = culprit_portable_roster::builtin_subset(&[culprit_core::engine_ids::MSSQL]).unwrap();
    assert_eq!(
        culprit_core::ResolvedSnapshot::resolve(&snapshot, &roster).err(),
        Some(culprit_core::EngineRefusal::InvalidSource),
    );
}

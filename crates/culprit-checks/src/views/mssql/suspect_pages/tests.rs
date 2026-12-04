use super::*;
use culprit_core::t;
fn read(active: &str, total: &str) -> SuspectPageHistoryRead {
    SuspectPageHistoryRead {
        target: culprit_core::DatabaseIdentity::server(
            culprit_core::engine_ids::MSSQL,
            "sample",
            "fixture.invalid",
            1433,
            None,
        )
        .into(),
        context: ObservationReadContext::Collector {
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
        },
        source: StateSourceCoverage::collected(culprit_core::source_id::SUSPECT_PAGES.into(), 1),
        read_complete: true,
        observation: Some(Box::new(MssqlSuspectPageHistory {
            database: "sample".into(),
            native_database_id: "7".into(),
            observed_at: "2020-01-01T00:00:00.5000000Z".into(),
            database_writable: Some(true),
            count: active.into(),
            retained_rows: total.into(),
            last_reported_time_without_offset: None,
            reset: culprit_core::ResetMarker::Unknown,
        })),
    }
}
#[test]
fn repaired_history_and_known_zero_remain_recorded_counts_without_an_integrity_verdict() {
    for (active, total) in [("0", "0"), ("0", "3"), ("2", "4")] {
        let report = explain(&read(active, total)).unwrap();
        assert_eq!(report.active_rows.as_deref(), Some(active));
        assert_eq!(report.retained_rows.as_deref(), Some(total));
        assert_eq!(report.metrics.len(), 2);
        assert!(report.limitations.contains(&t!("view.suspect_pages.limit.zero")));
        assert!(report.limitations.contains(&t!("view.suspect_pages.limit.incarnation")));
        assert!(report.last_reported_time_without_offset.is_none());
    }
}
#[test]
fn denied_unsupported_partial_and_missing_bodies_do_not_become_empty_healthy_history() {
    for code in [culprit_core::ErrorCode::PermissionDenied, culprit_core::ErrorCode::Unsupported] {
        let mut read = read("0", "0");
        read.observation = None;
        read.source = StateSourceCoverage::unavailable(culprit_core::source_id::SUSPECT_PAGES.into(), code, None);
        let report = explain(&read).unwrap();
        assert_eq!(report.source_state, Some(SourceState::Unavailable));
        assert!(report.retained_rows.is_none());
        assert!(report.active_rows.is_none());
        assert!(report.metrics.is_empty());
        assert!(report.source_reason.is_some());
    }
    let mut read = read("2", "4");
    read.source.complete_scope = false;
    read.source.state = SourceState::Partial;
    let report = explain(&read).unwrap();
    assert_eq!(report.retained_rows.as_deref(), Some("4"));
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert!(report.limitations.contains(&t!("view.suspect_pages.limit.read")));
    read.observation = None;
    read.read_complete = false;
    let report = explain(&read).unwrap();
    assert!(report.retained_rows.is_none());
    assert_eq!(report.source_state, Some(SourceState::Partial));
}
#[test]
fn foreign_scan_or_unavailable_original_source_never_reuses_a_positive_point() {
    let mut scan: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    scan.sources.clear();
    let mut original = read("0", "3");
    original.target = culprit_core::DatabaseIdentity::server(
        culprit_core::engine_ids::MSSQL,
        &scan.server.database,
        "fixture.invalid",
        1433,
        None,
    )
    .into();
    original.observation.as_mut().unwrap().database = scan.server.database.clone();
    assert!(original.is_valid());
    culprit_core::facts::mssql::set_suspect_pages(&mut scan, Some(Box::new(original)));
    assert!(explain_snapshot(&scan).unwrap().is_some());
    scan.record_unavailable_evidence(
        culprit_core::source_id::SUSPECT_PAGES,
        culprit_core::message!("view.suspect_pages.invalid"),
    );
    assert!(explain_snapshot(&scan).is_err());
    scan.sources.clear();
    let database = scan.server.database.clone();
    scan.server.database = "another-database".into();
    assert!(explain_snapshot(&scan).is_err());
    scan.server.database = database;
    scan.server.engine = culprit_core::engine_ids::POSTGRES;
    assert!(explain_snapshot(&scan).is_err());
}

#[test]
fn coverage_only_suspect_pages_belong_to_sql_server() {
    let mut sql_server: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    let mut postgres: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/postgres-demo.json")))
            .unwrap();
    for snapshot in [&mut sql_server, &mut postgres] {
        snapshot.record_unavailable_evidence(
            culprit_core::source_id::SUSPECT_PAGES,
            culprit_core::message!("engine.collected_analysis.not_captured"),
        );
    }

    let native = explain_snapshot(&sql_server).unwrap().unwrap();
    assert_eq!(native.source_state, Some(SourceState::Unavailable));
    assert_eq!(native.source_reason, Some(t!("engine.collected_analysis.not_captured")));
    assert!(native.metrics.is_empty());

    let roster = culprit_portable_roster::builtin_roster();
    let postgres_owner = roster.require(&culprit_core::engine_ids::POSTGRES).unwrap();
    let report = crate::Pipeline::builtin().run_admitted(postgres, &roster, postgres_owner).unwrap();
    assert!(report.snapshot.sources.iter().any(|source| source.source == culprit_core::source_id::SUSPECT_PAGES));
    assert!(
        report.suspect_pages.is_none(),
        "foreign suspect-page section: {}",
        serde_json::to_string(&report.suspect_pages).unwrap()
    );
}

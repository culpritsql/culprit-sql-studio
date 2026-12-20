use super::{
    ReplicationCondition, ReplicationFact, ReplicationObservation, ReplicationSnapshot, explain, explain_bounded,
};
use culprit_checks::views::replication::MAX_REPLICATION_REPORT_ENTRIES;
use culprit_model::replication::{ReplicationEntry, ReplicationReference};
use culprit_model::{Error, MeasurementScope, SourceState, t};
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    replication::NativeReplicationSample,
};
use culprit_protocol::ObservationReadContext;
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

pub(super) fn native_entry(
    row: &ReplicationObservation,
    details: culprit_check_kit::replication::Details,
    session: Option<&NativeReplicationSample>,
) -> ReplicationEntry {
    details.into_entry(ReplicationReference { source: row.source.clone(), observation_key: row.fact.key() }, session)
}

fn slot(name: &str, status: &str) -> ReplicationObservation {
    let set = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: NativeIdentity::new(name),
        scope: MeasurementScope::Server,
        counters: vec![NativeCounterSample::gauge(
            "kept",
            9_007_199_254_740_993,
            CounterUnit::Bytes,
            MeasurementScope::Server,
            "pg_replication_slots",
            "kept",
        )],
        properties: BTreeMap::from([
            ("kind".into(), "slot".into()),
            ("slot_name".into(), name.into()),
            ("slot_type".into(), "logical".into()),
            ("wal_status".into(), status.into()),
        ]),
    };
    ReplicationObservation {
        source: "pg_replication_slots".into(),
        fact: ReplicationFact::Native(Box::new(NativeReplicationSample::new(set).unwrap())),
    }
}

fn snapshot(rows: Vec<ReplicationObservation>) -> ReplicationSnapshot {
    ReplicationSnapshot {
        context: ObservationReadContext::collector(
            SystemTime::UNIX_EPOCH,
            SystemTime::UNIX_EPOCH + Duration::from_secs(1),
        )
        .unwrap()
        .into(),
        sources: vec![StateSourceCoverage::observed("pg_replication_slots".into(), rows.len() as u32, false)],
        observations: rows,
    }
}

#[test]
fn the_same_original_point_supplies_one_exact_reference_and_does_not_gain_a_sql_owner() {
    let input = snapshot(vec![slot("consumer-a", "lost")]);
    let before = serde_json::to_value(&input).unwrap();
    let report = explain(&input, true).unwrap();
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.state_rows, 1);
    assert_eq!(report.entries[0].conditions, [ReplicationCondition::SlotInvalid]);
    assert_eq!(report.entries[0].reference.observation_key, input.observations[0].fact.key());
    assert_eq!(report.entries[0].scope, MeasurementScope::Server);
    assert!(serde_json::to_string(&report).unwrap().contains("9007199254740993"));
    assert!(report.entries[0].session.is_none() && report.entries[0].unresolved_session_id.is_none());
    assert_eq!(serde_json::to_value(&input).unwrap(), before);
}

#[test]
fn an_archive_gap_cannot_rewrite_native_membership_counts_or_permission_failure_as_empty() {
    let mut input = snapshot(vec![slot("consumer-a", "lost")]);
    input.observations.clear();
    let error = explain(&input, true).unwrap_err();
    assert_eq!(error.diagnostic().and_then(|diagnostic| diagnostic.locator()), Some("view.replication.read"));
    assert_eq!(
        serde_json::to_value(error).unwrap(),
        serde_json::to_value(Error::invalid(t!("view.replication.invalid"))).unwrap(),
    );
    let report = explain(&input, false).unwrap();
    assert_eq!((report.native_rows, report.observed_rows, report.presented_rows), (1, 0, 0));
    assert_eq!(report.sources[0].state, SourceState::Partial);
    assert_eq!(
        report.sources[0].reason.as_ref().unwrap().source(),
        Some(&culprit_model::message!("view.replication.limit.read"))
    );
    assert!(report.entries.is_empty() && !report.read_complete);
    input.sources[0] = StateSourceCoverage::unavailable(
        "pg_replication_slots".into(),
        culprit_model::error::ErrorCode::PermissionDenied,
        None,
    );
    let unavailable = explain(&input, true).unwrap();
    assert_eq!(unavailable.sources[0].state, SourceState::Unavailable);
    assert_eq!(
        unavailable.sources[0].reason.as_ref().unwrap().source(),
        Some(&culprit_model::message!("view.replication.source_error"))
    );
    assert!(unavailable.entries.is_empty());
}

#[test]
fn presentation_is_bounded_after_all_native_states_are_examined_and_does_not_hide_the_late_invalid_slot() {
    let mut rows = (0..MAX_REPLICATION_REPORT_ENTRIES + 30)
        .map(|i| slot(&format!("consumer-{i}"), "reserved"))
        .collect::<Vec<_>>();
    let fault = slot("last-invalid-consumer", "lost");
    let key = fault.fact.key();
    rows.push(fault);
    let input = snapshot(rows);
    let (report, _, lookups) = culprit_model::lookup_observer::observe(|| explain(&input, true).unwrap());
    assert_eq!(lookups, 1, "one admitted replication policy for every row and both projections");
    assert!(report.entries_limited);
    assert_eq!(report.native_rows, input.observations.len() as u32);
    assert_eq!(report.observed_rows, report.native_rows);
    assert_eq!(report.presented_rows, MAX_REPLICATION_REPORT_ENTRIES as u32);
    assert_eq!(report.state_rows, 1);
    assert_eq!(report.entries[0].reference.observation_key, key);
    assert_eq!(input.observations.len(), MAX_REPLICATION_REPORT_ENTRIES + 31);
}

#[test]
fn an_unknown_native_family_does_not_fall_through_to_another_engines_replication_rules() {
    let mut input = snapshot(vec![slot("consumer-a", "lost")]);
    input.sources[0].source = "future-replication-source".into();
    input.observations[0].source = "future-replication-source".into();
    let report = explain(&input, true).unwrap();
    assert_eq!(report.state_rows, 0);
    assert!(report.entries[0].conditions.is_empty());
    assert!(report.entries[0].session.is_none());
}

#[test]
fn an_unclaimed_source_cannot_borrow_the_only_recognized_view_in_a_collector_read() {
    let mut input = snapshot(vec![slot("known", "lost")]);
    let mut other = slot("withheld", "lost");
    other.source = "future-replication-source".into();
    input.sources.push(StateSourceCoverage::observed(other.source.clone(), 1, false));
    input.observations.push(other);
    let report = explain(&input, true).unwrap();
    assert_eq!(report.observed_rows, 2);
    assert_eq!(report.state_rows, 1);
    let known = report.entries.iter().find(|row| row.reference.source == "pg_replication_slots").unwrap();
    assert_eq!(known.conditions, [ReplicationCondition::SlotInvalid]);
    let withheld = report.entries.iter().find(|row| row.reference.source == "future-replication-source").unwrap();
    assert!(withheld.conditions.is_empty());
    assert!(withheld.session.is_none());
}

#[test]
fn source_and_duplicate_identity_contradictions_fail_before_native_conditions_are_rendered() {
    let mut input = snapshot(vec![slot("consumer-a", "lost")]);
    input.sources[0].records = 2;
    input.observations.push(input.observations[0].clone());
    assert!(explain(&input, true).is_err());
    input.observations.pop();
    input.sources[0].records = 1;
    input.sources[0].state = SourceState::Empty;
    assert!(explain(&input, false).is_err());
}

#[test]
fn bounded_replication_orders_alerts_by_admitted_key_and_counts_them_at_zero_budget() {
    let mut input = snapshot(vec![slot("quiet", "reserved"), slot("last", "lost"), slot("first", "lost")]);
    let mut alerts = input.observations[1..].iter().map(|row| row.fact.key()).collect::<Vec<_>>();
    alerts.sort();
    for _ in 0..2 {
        let report = explain_bounded(&input, true, 1).unwrap();
        assert_eq!((report.observed_rows, report.presented_rows, report.state_rows), (3, 1, 2));
        assert_eq!(report.entries[0].reference.observation_key, alerts[0]);
        assert!(report.entries_limited);
        input.observations.reverse();
    }
    let counts = explain_bounded(&input, true, 0).unwrap();
    assert_eq!((counts.observed_rows, counts.presented_rows, counts.state_rows), (3, 0, 2));
    assert!(counts.entries_limited && counts.entries.is_empty());
    let last = input.observations.last_mut().unwrap();
    last.source = "unread".into();
    assert!(explain_bounded(&input, true, 0).is_err());
}

#[test]
fn postgres_target_never_falls_back_to_mysql_replication_or_mssql_coverage_limitations() {
    use culprit_model::DatabaseIdentity;
    use culprit_protocol::{NativeReadContext, SourcePartition};

    let target = DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "app",
        "pg.fixture.invalid",
        5432,
        None,
    );
    let context: super::ReplicationReadContext = ObservationReadContext::Native {
        context: Box::new(NativeReadContext {
            target: target.into(),
            partition: SourcePartition::Target,
            observed_from: "2025-01-01T00:00:00Z".into(),
            observed_until: "2025-01-01T00:00:01Z".into(),
            database_writable: None,
        }),
    }
    .into();

    // Even if an unclaimed source carries MySQL channel properties ("io_running" = "No", "sql_running" = "No"),
    // a PostgreSQL target must evaluate strictly its own NativeEngineSpec and never fall through to MySQL rules.
    let mysql_shaped_set = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: NativeIdentity::new("\"orders\""),
        scope: MeasurementScope::Server,
        counters: Vec::new(),
        properties: BTreeMap::from([
            ("channel".into(), "orders".into()),
            ("source_host".into(), "source.example.invalid".into()),
            ("io_running".into(), "No".into()),
            ("sql_running".into(), "No".into()),
        ]),
    };
    let mysql_shaped_row = ReplicationObservation {
        source: "unclaimed-channel-source".into(),
        fact: ReplicationFact::Native(Box::new(NativeReplicationSample::new(mysql_shaped_set).unwrap())),
    };
    let pg_snapshot = ReplicationSnapshot {
        context,
        sources: vec![
            StateSourceCoverage::observed("pg_replication_slots".into(), 0, true),
            StateSourceCoverage::observed("unclaimed-channel-source".into(), 1, true),
        ],
        observations: vec![mysql_shaped_row],
    };
    let report = explain(&pg_snapshot, true).unwrap();
    assert_eq!(report.state_rows, 0);
    assert!(report.entries[0].conditions.is_empty());
    for mssql_limit in [t!("view.replication.mssql.hyperscale.limit"), t!("view.replication.mssql.azure_local.limit")] {
        assert!(!report.limitations.contains(&mssql_limit), "unexpected MSSQL limitation: {mssql_limit}");
    }
}

#[test]
fn non_mssql_collector_snapshot_with_unclaimed_mssql_named_source_never_applies_mssql_coverage_limitations() {
    // Mixed PostgreSQL + unclaimed source under Collector context must not trigger MSSQL coverage limitations.
    let mut input = snapshot(vec![slot("consumer-a", "reserved")]);
    input.sources.push(StateSourceCoverage::observed("unclaimed-source".into(), 0, false));
    let report = explain(&input, true).unwrap();
    for mssql_limit in [t!("view.replication.mssql.hyperscale.limit"), t!("view.replication.mssql.azure_local.limit")] {
        assert!(!report.limitations.contains(&mssql_limit), "unexpected MSSQL limitation: {mssql_limit}");
    }
}

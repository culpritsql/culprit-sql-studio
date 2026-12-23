use super::*;
use crate::reports::fixtures::ReportFixture;
use culprit_core::telemetry::*;
use culprit_model::{MeasurementScope, coverage::SourceState, error::ErrorCode};
use culprit_model::{
    coverage::StateSourceCoverage,
    format,
    identity::NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    replication::NativeReplicationSample,
};
use culprit_protocol::{NativeReadContext, ObservationReadContext, SourcePartition};
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

const SOURCE: &str = "replication-channels";

fn channel(id: usize, stopped: bool) -> ReplicationObservation {
    let measurements = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: NativeIdentity::new(format!("channel-{id}")),
        scope: MeasurementScope::Server,
        counters: vec![NativeCounterSample::gauge(
            "received-source-log-position",
            9_007_199_254_740_993,
            CounterUnit::Bytes,
            MeasurementScope::Server,
            SOURCE,
            "read_source_log_pos",
        )],
        properties: BTreeMap::from([
            ("channel".into(), format!("channel-{id}")),
            ("io_running".into(), if stopped { "No" } else { "Yes" }.into()),
            ("sql_running".into(), "Yes".into()),
            ("source_log_file".into(), "bin.000007".into()),
            ("io_error_at_without_offset".into(), "261115 01:02:03".into()),
            ("last_sql_error".into(), "private-error-sql-password-canary".into()),
        ]),
    };
    ReplicationObservation {
        source: SOURCE.into(),
        fact: ReplicationFact::Native(Box::new(NativeReplicationSample::new(measurements).unwrap())),
    }
}

fn data(rows: Vec<ReplicationObservation>) -> Box<Report> {
    let mut data: Box<Report> = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mysql-demo.report.json"
    )))
    .unwrap();
    data.snapshot.pressure.as_mut().unwrap().native.replication = Some(Box::new(ReplicationSnapshot {
        context: ObservationReadContext::collector(
            SystemTime::UNIX_EPOCH,
            SystemTime::UNIX_EPOCH + Duration::from_secs(1),
        )
        .unwrap()
        .into(),
        sources: vec![StateSourceCoverage::observed(SOURCE.into(), rows.len() as u32, false)],
        observations: rows,
    }));
    data
}

fn native(data: &mut Report) -> &mut ReplicationSnapshot {
    data.snapshot.pressure.as_mut().unwrap().native.replication.as_deref_mut().unwrap()
}

#[test]
fn native_replication_is_bounded_after_all_states_are_examined_and_keeps_exact_references_and_values() {
    let mut rows = (0..REPLICATION_ENTRIES + 5).map(|index| channel(index, false)).collect::<Vec<_>>();
    let stopped = channel(REPLICATION_ENTRIES + 5, true);
    let stopped_key = stopped.fact.key();
    rows.push(stopped);
    let mut data = data(rows);
    let mut stale = culprit_core::analysis::replication::explain_bounded(native(&mut data), true, 256).unwrap();
    let mut forged = stale.clone();
    forged.title = culprit_model::i18n::ReportText::display_only("stale-derived-report-canary");
    assert!(
        culprit_core::SharedDetail::Replication(Box::new(forged))
            .bind(data.snapshot.section_origin().unwrap())
            .is_err()
    );
    stale.summary = "stale-derived-report-canary".into();
    data.put_shared_fixture(culprit_core::SharedDetail::Replication(Box::new(stale)));
    let before = serde_json::to_value(&data.snapshot.pressure.as_ref().unwrap().native.replication).unwrap();
    let value = render_granted_fixture_report(&data).unwrap();
    let evidence = &value["replication_evidence"];
    assert_eq!(evidence["native_rows"], REPLICATION_ENTRIES + 6);
    assert_eq!(evidence["observed_rows"], REPLICATION_ENTRIES + 6);
    assert_eq!(evidence["state_rows"], 1);
    assert_eq!(evidence["presented_rows"], REPLICATION_ENTRIES);
    assert_eq!(evidence["entries"].as_array().unwrap().len(), REPLICATION_ENTRIES);
    assert_eq!(evidence["entries_limited"], true);
    assert_eq!(evidence["sources"][0]["state"], "partial");
    assert_eq!(evidence["read_complete"], true);
    assert_eq!(evidence["read_context"]["native"], false);
    assert_eq!(evidence["entries"][0]["reference"]["observation_key"], stopped_key);
    assert_eq!(evidence["entries"][0]["reference"]["source"], SOURCE);
    assert_eq!(evidence["entries"][0]["scope"], "server");
    assert_eq!(evidence["entries"][0]["conditions"][0], "receiver-stopped");
    let body = serde_json::to_string(evidence).unwrap();
    assert!(body.contains(&format::digits("9007199254740993".into())));
    assert!(body.contains("bin.000007") && body.contains("261115 01:02:03"));
    assert!(!body.contains("stale-derived-report-canary") && !body.contains("private-error-sql-password-canary"));
    assert_eq!(before, serde_json::to_value(&data.snapshot.pressure.as_ref().unwrap().native.replication).unwrap());
    assert!(value["pressure"]["replicas"].is_array());
}

#[test]
fn empty_partial_denied_and_unsupported_replication_reads_preserve_source_flags_without_native_points() {
    for coverage in [
        StateSourceCoverage::collected(SOURCE.into(), 0),
        StateSourceCoverage::observed(SOURCE.into(), 0, false),
        StateSourceCoverage::unavailable(SOURCE.into(), ErrorCode::PermissionDenied, None),
        StateSourceCoverage::not_applicable(SOURCE.into()),
    ] {
        let expected_state = coverage.state;
        let mut data = data(vec![]);
        native(&mut data).sources = vec![coverage];
        let value = render_granted_fixture_report(&data).unwrap();
        let evidence = &value["replication_evidence"];
        assert_eq!(evidence["sources"][0]["state"], serde_json::to_value(expected_state).unwrap());
        assert_eq!(evidence["native_rows"], 0);
        assert_eq!(evidence["observed_rows"], 0);
        assert_eq!(evidence["state_rows"], 0);
        assert_eq!(evidence["presented_rows"], 0);
        assert_eq!(evidence["entries"].as_array().unwrap().len(), 0);
        assert_eq!(evidence["entries_limited"], false);
        if expected_state == SourceState::Unavailable {
            assert!(evidence["sources"][0]["reason"]["text"].as_str().is_some_and(|reason| !reason.is_empty()));
        }
        assert!(value.get("replication_evidence_unavailable").is_none());
    }
}

#[test]
fn native_read_bounds_do_not_serialize_private_database_routes_or_invent_qualified_member_coverage() {
    let mut data = data(vec![channel(0, false)]);
    native(&mut data).context = ObservationReadContext::Native {
        context: Box::new(NativeReadContext {
            target: culprit_model::identity::DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MYSQL,
                "app",
                "private-replication-route-canary.invalid",
                3306,
                None,
            )
            .into(),
            partition: SourcePartition::Target,
            observed_from: "2026-11-16T10:00:00Z".into(),
            observed_until: "2026-11-16T10:00:01Z".into(),
            database_writable: None,
        }),
    }
    .into();
    let value = render_granted_fixture_report(&data).unwrap();
    let evidence = &value["replication_evidence"];
    assert_eq!(evidence["read_context"]["native"], true);
    assert_eq!(evidence["read_context"]["observed_from"], "2026-11-16T10:00:00Z");
    assert_eq!(evidence["sources"][0]["state"], "partial");
    assert!(
        evidence["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value == &json!(culprit_model::t!("view.replication.limit.origin")))
    );
    assert!(!serde_json::to_string(evidence).unwrap().contains("private-replication-route-canary"));
}

#[test]
fn contradictory_replication_membership_is_unavailable_instead_of_a_clean_empty_report() {
    let mut data = data(vec![channel(0, false)]);
    native(&mut data).sources[0].records = 0;
    let value = render_granted_fixture_report(&data).unwrap();
    assert!(value.get("replication_evidence").is_none());
    assert_eq!(value["replication_evidence_unavailable"], culprit_model::t!("mcp.waits.replication_unavailable"));
    assert!(!serde_json::to_string(&value).unwrap().contains("private-error-sql-password-canary"));
    data.snapshot.pressure.as_mut().unwrap().native.replication = None;
    let absent = render_granted_fixture_report(&data).unwrap();
    assert!(absent.get("replication_evidence").is_none() && absent.get("replication_evidence_unavailable").is_none());
}

#[test]
fn redacted_replication_masks_channels_files_and_keys_while_keeping_exact_counts() {
    let mut rows = (0..3).map(|index| channel(index, false)).collect::<Vec<_>>();
    let stopped = channel(9, true);
    let stopped_key = stopped.fact.key();
    rows.push(stopped);
    let data = data(rows);
    let value = render_redacted_fixture_report(&data).unwrap();
    let evidence = &value["replication_evidence"];
    assert_eq!(evidence["native_rows"], 4);
    assert_eq!(evidence["observed_rows"], 4);
    assert_eq!(evidence["state_rows"], 1);
    assert_eq!(evidence["sources"][0]["state"], "partial");
    assert_eq!(evidence["entries"][0]["reference"]["source"], SOURCE);
    assert_ne!(evidence["entries"][0]["reference"]["observation_key"], stopped_key);
    assert_eq!(evidence["entries"][0]["scope"], "server");
    assert_eq!(evidence["entries"][0]["conditions"][0], "receiver-stopped");
    let body = serde_json::to_string(evidence).unwrap();
    assert!(body.contains(&format::digits("9007199254740993".into())));
    for private in ["bin.000007", "channel-9", stopped_key.as_str(), "private-error-sql-password-canary"] {
        assert!(!body.contains(private), "redacted replication leaked `{private}`");
    }
}

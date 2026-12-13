use super::{ConnectionOutcomeSnapshot, explain, t};
use culprit_model::DatabaseIdentity;
use culprit_model::resources::ConnectionOutcomeObservation;
use culprit_model::{
    MeasurementScope, ResetMarker, SourceState,
    resources::{ConnectionOutcomeAvailability, ConnectionOutcomeMetricKind},
};
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::NativeIdentity,
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    runtime_measurement::MeasurementValue,
};
use culprit_protocol::ObservationReadContext;
use std::collections::BTreeMap;

pub(crate) fn snapshot(version: u32) -> ConnectionOutcomeSnapshot {
    ConnectionOutcomeSnapshot {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "fixture",
            "fixture.invalid",
            5432,
            None,
        )
        .into(),
        context: ObservationReadContext::Collector {
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
        },
        sources: vec![StateSourceCoverage::observed("pg_stat_database".into(), 1, true)],
        observations: vec![ConnectionOutcomeObservation {
            source: "pg_stat_database".into(),
            counters: NativeCounterSet {
                ratios: Vec::new(),
                ratio_gaps: Vec::new(),
                identity: NativeIdentity::new("pg_stat_database").qualified("dbid", "42"),
                scope: MeasurementScope::Database,
                properties: BTreeMap::from([
                    ("datname".into(), "fixture".into()),
                    ("server_version_num".into(), version.to_string()),
                    ("counter_observed_at".into(), "2020-01-02T00:00:00Z".into()),
                ]),
                counters: vec![
                    count("sessions", "9007199254740993"),
                    count("sessions_abandoned", "0"),
                    count("sessions_killed", "7"),
                    NativeCounterSample {
                        key: "active_time".into(),
                        value: MeasurementValue::Real(0.0),
                        unit: CounterUnit::Milliseconds,
                        nature: CounterNature::Cumulative,
                        scope: MeasurementScope::Database,
                        reset: ResetMarker::Unknown,
                        native_object: "pg_stat_database".into(),
                        native_name: "active_time".into(),
                        native_instance: None,
                        native_type: None,
                    },
                ],
            },
        }],
    }
}
fn count(key: &str, value: &str) -> NativeCounterSample {
    NativeCounterSample {
        key: key.into(),
        value: MeasurementValue::Integer(value.into()),
        unit: CounterUnit::Count,
        nature: CounterNature::Cumulative,
        scope: MeasurementScope::Database,
        reset: ResetMarker::At("2020-01-01T00:00:00Z".into()),
        native_object: "pg_stat_database".into(),
        native_name: key.into(),
        native_instance: None,
        native_type: None,
    }
}

#[test]
fn native_outcomes_keep_exact_values_distinct_reasons_and_no_invented_query_or_session_latency() {
    let raw = snapshot(180000);
    let report = explain(&raw, true).unwrap();
    assert_eq!((report.native_rows, report.observed_rows, report.mapped_rows), (1, 1, 1));
    assert_eq!(report.entries[0].scope, MeasurementScope::Database);
    let metrics = &report.entries[0].metrics;
    let metric = |kind| metrics.iter().find(|metric| metric.kind == kind).unwrap();
    assert_eq!(
        metric(ConnectionOutcomeMetricKind::SessionsEstablished).value,
        Some(MeasurementValue::Integer("9007199254740993".into()))
    );
    assert_eq!(
        metric(ConnectionOutcomeMetricKind::SessionsLostClient).value,
        Some(MeasurementValue::Integer("0".into()))
    );
    assert_eq!(metric(ConnectionOutcomeMetricKind::SessionsFatal).value, None);
    assert_eq!(metric(ConnectionOutcomeMetricKind::SessionsFatal).availability, ConnectionOutcomeAvailability::Unknown);
    assert_eq!(
        metric(ConnectionOutcomeMetricKind::SessionsOperatorTerminated).value,
        Some(MeasurementValue::Integer("7".into()))
    );
    assert_eq!(metric(ConnectionOutcomeMetricKind::ActiveTime).value, Some(MeasurementValue::Real(0.0)));
    assert_eq!(report.entries[0].reference.observation_key, raw.observations[0].key().unwrap());
    assert!(report.limitations.contains(&t!("view.connection_outcomes.limit.owner")));
    assert!(report.limitations.contains(&t!("view.connection_outcomes.limit.current")));
}

#[test]
fn older_native_schema_is_unsupported_while_zero_unknown_and_unknown_reset_remain_separate() {
    let mut legacy = snapshot(130000);
    legacy.observations[0].counters.counters.clear();
    for key in [
        "sessions",
        "sessions_abandoned",
        "sessions_fatal",
        "sessions_killed",
        "session_time",
        "active_time",
        "idle_in_transaction_time",
    ] {
        legacy.observations[0].counters.properties.insert(format!("has_{key}"), "false".into());
    }
    let report = explain(&legacy, true).unwrap();
    assert!(
        report.entries[0]
            .metrics
            .iter()
            .all(|metric| metric.availability == ConnectionOutcomeAvailability::Unsupported && metric.value.is_none())
    );
    let mut current = snapshot(140000);
    for counter in &mut current.observations[0].counters.counters {
        counter.reset = ResetMarker::Unknown;
    }
    let report = explain(&current, true).unwrap();
    assert!(report.entries[0].metrics.iter().all(|metric| metric.rate.is_none()));
    assert_eq!(report.entries[0].metrics[1].value, Some(MeasurementValue::Integer("0".into())));
    assert!(report.limitations.contains(&t!("view.connection_outcomes.limit.lifetime")));
}

#[test]
fn missing_archived_rows_do_not_rewrite_counts_or_create_healthy_absence() {
    let mut raw = snapshot(180000);
    raw.observations.clear();
    assert!(explain(&raw, true).is_err());
    let report = explain(&raw, false).unwrap();
    assert_eq!((report.native_rows, report.observed_rows, report.mapped_rows), (1, 0, 0));
    assert_eq!(report.sources[0].state, SourceState::Partial);
    assert_eq!(
        report.sources[0].reason.as_ref().unwrap().source(),
        Some(&culprit_model::message!("view.connection_outcomes.limit.read"))
    );
    assert!(report.entries.is_empty());
    assert!(report.limitations.contains(&t!("view.connection_outcomes.limit.read")));
    assert_eq!(raw.sources[0].records, 1);
}

#[test]
fn unavailable_and_unrelated_native_counters_keep_their_original_coverage() {
    let mut raw = snapshot(180000);
    raw.observations.clear();
    raw.sources[0] = StateSourceCoverage::unavailable(
        "pg_stat_database".into(),
        culprit_model::error::ErrorCode::PermissionDenied,
        None,
    );
    let report = explain(&raw, true).unwrap();
    assert_eq!(report.sources[0].state, SourceState::Unavailable);
    assert_eq!(
        report.sources[0].reason.as_ref().unwrap().source(),
        Some(&culprit_model::message!("view.connection_outcomes.limit.source"))
    );
    assert!(report.entries.is_empty());
    let mut raw = snapshot(180000);
    raw.observations[0].counters.identity = NativeIdentity::new("other-counter");
    let report = explain(&raw, true).unwrap();
    assert_eq!((report.native_rows, report.observed_rows, report.mapped_rows), (1, 1, 0));
    assert_eq!(report.sources[0].state, SourceState::Collected);
    assert!(report.limitations.contains(&t!("view.connection_outcomes.limit.no_facts")));
}

#[test]
fn report_profiles_each_row_once_and_refuses_a_bad_row_beyond_the_display_limit() {
    use culprit_checks::views::connection_outcomes::{self, MAX_CONNECTION_OUTCOME_REPORT_ENTRIES};

    let mut raw = snapshot(180000);
    let sample = raw.observations.pop().unwrap();
    raw.observations = (0..=MAX_CONNECTION_OUTCOME_REPORT_ENTRIES)
        .map(|ordinal| {
            let mut row = sample.clone();
            row.counters.identity = NativeIdentity::new("pg_stat_database").qualified("dbid", ordinal.to_string());
            row
        })
        .collect();
    raw.sources[0].records = raw.observations.len() as u32;
    raw.observations.last_mut().unwrap().counters.properties.insert("has_sessions_fatal".into(), "false".into());

    let calls = std::cell::Cell::new(0);
    let report = connection_outcomes::explain(raw.originals(), true, |row| {
        calls.set(calls.get() + 1);
        raw.profile(row)
    })
    .unwrap();
    assert_eq!(calls.get(), raw.observations.len());
    assert_eq!(report.entries.len(), MAX_CONNECTION_OUTCOME_REPORT_ENTRIES);
    assert_eq!(report.mapped_rows, raw.sources[0].records);
    assert!(report.entries_limited);
    assert!(report.limitations.contains(&t!("view.connection_outcomes.limit.unsupported")));
    assert!(report.entries.iter().flat_map(|entry| &entry.metrics).all(|metric| metric.rate.is_none()));

    let last = raw.observations.last_mut().unwrap();
    last.counters.properties.insert("datname".into(), "foreign".into());
    assert!(explain(&raw, true).is_err());
    assert!(explain(&raw, false).is_err());
    assert!(raw.rates().is_empty());
}

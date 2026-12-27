use super::{ReplicationCondition, ReplicationFact, ReplicationObservation, tests::native_entry, with_sample};
use culprit_model::MeasurementScope;
use culprit_model::replication::ReplicationEntry;
use culprit_model::replication::ReplicationField;
use culprit_model::t;
use culprit_model::{
    NativeActivityIdentity,
    identity::NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    replication::NativeReplicationSample,
};

fn conditions(row: &ReplicationObservation, sample: &NativeReplicationSample) -> Option<Vec<ReplicationCondition>> {
    with_sample(row, sample, culprit_postgres_knowledge::family::replica_view::conditions)
}

fn explain(row: &ReplicationObservation, sample: &NativeReplicationSample) -> Option<ReplicationEntry> {
    with_sample(row, sample, |native| culprit_postgres_knowledge::family::replica_view::describe(native, sample))
        .map(|(details, session)| native_entry(row, details, session))
}

use std::collections::BTreeMap;

fn row(
    source: &str,
    kind: &str,
    properties: &[(&str, &str)],
    counters: Vec<NativeCounterSample>,
) -> ReplicationObservation {
    let mut values = BTreeMap::from([("kind".into(), kind.into())]);
    values.extend(properties.iter().map(|(key, value)| (key.to_string(), value.to_string())));
    let sample = NativeReplicationSample::new(NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: NativeIdentity::new(source).qualified("native_id", "original"),
        scope: MeasurementScope::Server,
        counters,
        properties: values,
    })
    .unwrap();
    ReplicationObservation { source: source.into(), fact: ReplicationFact::Native(Box::new(sample)) }
}

fn report(row: &ReplicationObservation) -> ReplicationEntry {
    let ReplicationFact::Native(sample) = &row.fact else { panic!() };
    explain(row, sample).unwrap()
}

fn fields(report: &ReplicationEntry) -> BTreeMap<&str, &ReplicationField> {
    report
        .fields
        .iter()
        .chain(report.groups.iter().flat_map(|group| &group.fields))
        .map(|field| (field.key.as_str(), field))
        .collect()
}

fn bytes(key: &str, value: u64) -> NativeCounterSample {
    NativeCounterSample::gauge(key, value, CounterUnit::Bytes, MeasurementScope::Server, "pg_replication_slots", key)
}

#[test]
fn only_original_known_native_source_and_row_kind_select_postgresql_meaning() {
    for (source, kind) in [("other_source", "slot"), ("pg_recovery", "sender"), ("pg_stat_replication", "unknown")] {
        let point = row(source, kind, &[], vec![]);
        let ReplicationFact::Native(sample) = &point.fact else { panic!() };
        assert!(explain(&point, sample).is_none());
        assert!(conditions(&point, sample).is_none());
    }
    let mut point = row("pg_recovery", "standby", &[], vec![]);
    let ReplicationFact::Native(sample) = &mut point.fact else { panic!() };
    sample.measurements.scope = MeasurementScope::Database;
    let ReplicationFact::Native(sample) = &point.fact else { panic!() };
    assert!(conditions(&point, sample).is_none());
    let original = row("pg_recovery", "standby", &[("receiver", "streaming")], vec![]);
    let different = row("pg_recovery", "standby", &[("receiver", "stopped")], vec![]);
    let ReplicationFact::Native(sample) = &different.fact else { panic!() };
    assert!(explain(&original, sample).is_none());
}

#[test]
fn exact_slot_bytes_native_zero_and_missing_margin_do_not_infer_loss_or_healthy_storage() {
    let point = row(
        "pg_replication_slots",
        "slot",
        &[("restart_lsn", "FFFFFFFF/FFFFFFFE")],
        vec![bytes("kept", 9_007_199_254_740_993), bytes("safe_wal_size", 0)],
    );
    let result = report(&point);
    let values = fields(&result);
    assert_eq!(
        values["kept"].value.as_deref(),
        Some(culprit_model::format::digits("9007199254740993".into()).as_str())
    );
    assert_eq!(values["safe_wal_size"].value.as_deref(), Some("0"));
    assert_eq!(values["restart_lsn"].value.as_deref(), Some("FFFFFFFF/FFFFFFFE"));
    assert!(result.conditions.is_empty());
    let missing = report(&row("pg_replication_slots", "slot", &[], vec![bytes("kept", 0)]));
    assert!(fields(&missing)["safe_wal_size"].value.is_none());
    assert_eq!(missing.conditions, result.conditions);
    let negative = report(&row("pg_replication_slots", "slot", &[("kept_native", "-1")], vec![]));
    assert_eq!(fields(&negative)["kept"].value.as_deref(), Some("-1"));
    assert!(negative.conditions.is_empty());
}

#[test]
fn only_native_slot_loss_and_unreserved_states_qualify_conditions() {
    for (properties, expected) in [
        (vec![("wal_status", "lost")], vec![ReplicationCondition::SlotInvalid]),
        (vec![("invalidation_reason", "idle_timeout")], vec![ReplicationCondition::SlotInvalid]),
        (vec![("conflicting", "true")], vec![ReplicationCondition::SlotInvalid]),
        (vec![("wal_status", "unreserved")], vec![ReplicationCondition::WalUnreserved]),
        (vec![("wal_status", "extended")], vec![]),
        (vec![("active", "false"), ("synced", "true")], vec![]),
    ] {
        assert_eq!(report(&row("pg_replication_slots", "slot", &properties, vec![])).conditions, expected);
    }
}

#[test]
fn synchronized_slot_timestamp_is_sync_interruption_without_a_consumer_abandonment_claim() {
    let point = row(
        "pg_replication_slots",
        "slot",
        &[("synced", "true"), ("active", "false"), ("inactive_since", "2026-11-13T06:00:00.123456Z")],
        vec![],
    );
    let result = report(&point);
    assert_eq!(fields(&result)["inactive_since"].label, t!("view.replication.postgres.sync_stopped_at"));
    assert_eq!(result.explanation, t!("view.replication.postgres.slot.synced_explanation"));
    assert!(result.conditions.is_empty());
    let unknown =
        report(&row("pg_replication_slots", "slot", &[("inactive_since", "2026-11-13T06:00:00.123456Z")], vec![]));
    assert_eq!(fields(&unknown)["inactive_since"].label, t!("view.replication.postgres.inactive_since"));
}

#[test]
fn pause_request_is_not_paused_and_legacy_boolean_requires_original_version_semantics() {
    for (properties, paused) in [
        (vec![("replay_pause_requested", "true"), ("replay_pause_state", "pause requested")], false),
        (vec![("replay_pause_state", "paused")], true),
        (vec![("server_version_num", "130000"), ("replay_paused", "true")], true),
        (vec![("server_version_num", "170000"), ("replay_paused", "true")], false),
        (vec![("replay_paused", "true")], false),
    ] {
        assert_eq!(
            report(&row("pg_recovery", "standby", &properties, vec![]))
                .conditions
                .contains(&ReplicationCondition::ReplayPaused),
            paused
        );
    }
}

#[test]
fn unsupported_columns_native_null_and_denied_pause_access_remain_distinct() {
    let point = row(
        "pg_recovery",
        "standby",
        &[
            ("column_availability", r#"{"written_lsn":true,"receiver_received_lsn":false,"replay_pause_state":true}"#),
            ("replay_pause_access", r#"{"requested":true,"state":false}"#),
        ],
        vec![],
    );
    let result = report(&point);
    let values = fields(&result);
    assert!(values["written_lsn"].value.is_none());
    assert_eq!(values["column:written_lsn"].value, Some(t!("view.replication.postgres.supported")));
    assert_eq!(values["column:receiver_received_lsn"].value, Some(t!("view.replication.postgres.unsupported")));
    assert_eq!(values["access:state"].value, Some(t!("view.replication.postgres.denied")));
    assert_eq!(values["access:requested"].value, Some(t!("view.replication.postgres.allowed")));
    assert!(values["access:paused"].value.is_none());
    assert!(result.conditions.is_empty());
}

#[test]
fn sender_intervals_and_native_clocks_retain_exact_spelling_without_query_attribution() {
    let mut point = row(
        "pg_stat_replication",
        "sender",
        &[
            ("write_lag", "00:00:00.123456"),
            ("reply_time", "2030-01-01T00:00:00.654321Z"),
            ("sent_lsn", "FFFFFFFF/FFFFFFFF"),
        ],
        vec![],
    );
    let ReplicationFact::Native(sample) = &mut point.fact else { panic!() };
    sample.unresolved_session_id = Some("42".into());
    let result = report(&point);
    let values = fields(&result);
    assert_eq!(values["write_lag"].value.as_deref(), Some("00:00:00.123456"));
    assert_eq!(values["reply_time"].value.as_deref(), Some("2030-01-01T00:00:00.654321Z"));
    assert_eq!(values["sent_lsn"].value.as_deref(), Some("FFFFFFFF/FFFFFFFF"));
    assert!(result.session.is_none());
    assert_eq!(result.unresolved_session_id.as_deref(), Some("42"));
    assert!(result.conditions.is_empty());
    let ReplicationFact::Native(sample) = &mut point.fact else { panic!() };
    sample.unresolved_session_id = None;
    sample.session = Some(NativeActivityIdentity { id: "42".into(), generation: "2026-11-13T06:00:00.123456Z".into() });
    let expected = sample.session.clone();
    assert_eq!(report(&point).session, expected);
}

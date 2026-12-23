//! What a shared copy of a model value says. A name is shown without a password in it, by [`without_secrets`]. A value
//! from a query or a table is left out, or has a label from [`HiddenValues`].

use std::collections::BTreeMap;

use crate::Result;
use crate::error_detail::CollectionStop;
use crate::identity::{
    BaselineReference, DatabaseIdentity, DatabaseLocation, NativeIdentity, ScanReference, SharedResourceIdentity,
};
use crate::native_counters::NativeCounterSet;
use crate::replication::NativeReplicationSample;
use crate::resources::ResourceMetricSample;
use crate::time::{MeasurementContext, MeasurementSource, ResetMarker};
use crate::{REDACTED_PLACEHOLDER, hide_secrets, without_secrets};

/// Names what goes with the value that holds it, which masking code drops as a whole.
pub fn withheld<T>(_: T) {}

/// Only native statuses explicitly declared for a replica role can be shared.
#[derive(Clone, Copy, Default)]
pub struct ReplicaStatuses {
    pub states: &'static [&'static str],
    pub sync_modes: &'static [&'static str],
    pub wal_states: &'static [&'static str],
}

/// Suppress unknown native vocabulary without changing the observation it accompanied.
pub fn keep_declared(value: &mut Option<String>, names: &[&str]) {
    if value.as_deref().is_some_and(|text| !names.contains(&text)) {
        *value = None;
    }
}

pub fn redact_identity(identity: &mut DatabaseIdentity) {
    let DatabaseIdentity { engine, database, location, incarnation } = identity;
    public(engine);
    hide_secrets([database]);
    hide_secrets(incarnation);
    match location {
        DatabaseLocation::Server { host, port, instance } => {
            public((host, port));
            hide_secrets(instance);
        }
        DatabaseLocation::Socket { directory, port } => public((directory, port)),
        DatabaseLocation::File { path } => hide_secrets([path]),
        DatabaseLocation::Unknown => {}
    }
}

pub fn redact_resource_identity(identity: &mut SharedResourceIdentity) {
    for native in [&mut identity.namespace, &mut identity.native] {
        redact_native_identity(native);
    }
}

pub fn redact_native_identity(identity: &mut NativeIdentity) {
    let NativeIdentity { id, qualifiers } = identity;
    hide_secrets([id]);
    hide_secrets(qualifiers.values_mut());
}

pub fn redact_measurement(measurement: &mut MeasurementContext) {
    redact_identity(&mut measurement.database);
    if let Some(population) = &mut measurement.population {
        redact_native_identity(population);
    }
    if let MeasurementSource::Named(source) = &mut measurement.source {
        hide_secrets([source]);
    }
}

mod labels;
mod pressure;
pub use labels::HiddenValues;

mod recorded;
pub use recorded::*;

pub fn redact_reference(reference: &mut ScanReference) {
    let ScanReference { id, taken_at, database } = reference;
    public(taken_at);
    hide_secrets(id);
    if let Some(database) = database {
        redact_identity(database);
    }
}

pub fn redact_baseline(reference: &mut BaselineReference) {
    let BaselineReference { purpose, scan, measurement } = reference;
    public(purpose);
    redact_reference(scan);
    if let Some(measurement) = measurement {
        redact_measurement(measurement);
    }
}

pub fn redact_resource_measurement_fields(replica_id: &mut Option<String>, metrics: &mut [ResourceMetricSample]) {
    hide_secrets(replica_id);
    hide_secrets(metrics.iter_mut().map(|metric| &mut metric.key));
}

/// Shows the names of a counter set. Only a property that the engine's readers write shows its value.
pub fn redact_resource_counters(
    mut samples: Vec<NativeCounterSet>,
    known_property: impl Fn(&str) -> bool,
) -> Result<Vec<NativeCounterSet>> {
    if samples.iter().any(|sample| !sample.is_valid()) {
        return Err(CollectionStop::InvalidPage.error());
    }
    for sample in &mut samples {
        redact_counter_set(sample)?;
        for (name, value) in &mut sample.properties {
            if known_property(name) {
                hide_secrets([value]);
            } else {
                *value = REDACTED_PLACEHOLDER.into();
            }
        }
    }
    samples.iter().all(NativeCounterSet::is_valid).then_some(samples).ok_or_else(|| CollectionStop::InvalidPage.error())
}

/// Takes the passwords out of every name of a counter set. The caller decides about the values of its properties.
pub fn redact_counter_set(sample: &mut NativeCounterSet) -> Result<()> {
    let NativeCounterSet { identity, scope, counters, ratios, ratio_gaps, properties } = sample;
    public(scope);
    redact_native_identity(identity);
    for names in [&mut identity.qualifiers, properties] {
        let named = names.len();
        *names =
            std::mem::take(names).into_iter().map(|(name, value)| (without_secrets(&name).into(), value)).collect();
        // Two names became one, and nobody can tell which value belongs to it.
        if names.len() != named {
            return Err(CollectionStop::InvalidPage.error());
        }
    }
    for counter in counters {
        hide_secrets([&mut counter.key, &mut counter.native_object, &mut counter.native_name]);
        hide_secrets(counter.native_instance.iter_mut().chain(&mut counter.native_type));
        if let ResetMarker::Generation(generation) = &mut counter.reset {
            hide_secrets([generation]);
        }
    }
    for gap in ratio_gaps {
        hide_secrets([&mut gap.key, &mut gap.native_object, &mut gap.native_name]);
        hide_secrets(&mut gap.native_instance);
    }
    for ratio in ratios {
        hide_secrets(ratio.numerator.iter_mut().chain(&mut ratio.base));
    }
    Ok(())
}

pub fn redact_native_replication_sample(sample: &mut NativeReplicationSample) -> Result<()> {
    if !sample.is_valid() {
        return Err(CollectionStop::InvalidPage.error());
    }
    redact_counter_set(&mut sample.measurements)?;
    for (name, value) in &mut sample.measurements.properties {
        let public = value.is_empty() || public_replication_property(name, value) == Some(true);
        if public || named_replication_property(name) {
            hide_secrets([value]);
        } else {
            *value = REDACTED_PLACEHOLDER.into();
        }
    }
    if let Some(session) = &mut sample.session {
        hide_secrets([&mut session.id, &mut session.generation]);
    }
    hide_secrets(sample.unresolved_session_id.iter_mut().chain(&mut sample.slot_name));
    sample.key = sample.measurements.key()?;
    if !sample.is_valid() {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(())
}

/// Names, addresses, files and states of the replicas themselves, which the engine reports as text.
fn named_replication_property(name: &str) -> bool {
    matches!(
        name,
        "name"
            | "slot_name"
            | "active_pid"
            | "database"
            | "database_oid"
            | "read_database_oid"
            | "plugin"
            | "channel"
            | "source_host"
            | "source_uuid"
            | "source_log_file"
            | "relay_source_log_file"
            | "relay_log_file"
            | "until_log_file"
            | "replicate_do_db"
            | "replicate_ignore_db"
            | "replicate_do_table"
            | "replicate_ignore_table"
            | "replicate_wild_do_table"
            | "replicate_wild_ignore_table"
            | "replicate_ignore_server_ids"
            | "replicate_rewrite_db"
            | "replicate_do_domain_ids"
            | "replicate_ignore_domain_ids"
            | "io_state"
            | "sql_running_state"
            | "sql_state"
    )
}

fn public_replication_property(name: &str, value: &str) -> Option<bool> {
    Some(match name {
        "kind" => matches!(value, "sender" | "standby" | "slot"),
        "slot_type" => matches!(value, "logical" | "physical"),
        "state" => matches!(value, "startup" | "catchup" | "streaming" | "backup" | "stopping"),
        "sync_state" => matches!(value, "async" | "potential" | "sync" | "quorum"),
        "wal_status" => matches!(value, "reserved" | "extended" | "unreserved" | "lost"),
        "invalidation_reason" => {
            matches!(value, "wal_removed" | "rows_removed" | "wal_level_insufficient" | "idle_timeout")
        }
        "receiver" => matches!(value, "startup" | "streaming" | "waiting" | "restarting" | "stopping" | "stopped"),
        "replay_pause_state" => matches!(value, "not paused" | "pause requested" | "paused"),
        "io_running" | "sql_running" => matches!(value, "Yes" | "No" | "Connecting"),
        "until_condition" => matches!(
            value,
            "None" | "Source" | "Master" | "Relay" | "SQL_BEFORE_GTIDS" | "SQL_AFTER_GTIDS" | "SQL_AFTER_MTS_GAPS"
        ),
        "using_gtid" => matches!(value, "No" | "Current_Pos" | "Slave_Pos"),
        "parallel_mode" => matches!(value, "none" | "minimal" | "conservative" | "optimistic" | "aggressive"),
        "active"
        | "logical"
        | "failover"
        | "synced"
        | "temporary"
        | "two_phase"
        | "conflicting"
        | "streaming_configured"
        | "replay_paused"
        | "replay_pause_requested"
        | "read_standby"
        | "full_visibility" => {
            matches!(value, "true" | "false")
        }
        "xmin" | "catalog_xmin" | "backend_xmin" | "sync_priority" | "receive_start_tli" | "received_tli"
        | "server_version_num" => !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()),
        "restart_lsn"
        | "confirmed_flush_lsn"
        | "sent_lsn"
        | "write_lsn"
        | "flush_lsn"
        | "replay_lsn"
        | "receive_lsn"
        | "current_lsn"
        | "two_phase_at"
        | "receive_start_lsn"
        | "receiver_received_lsn"
        | "written_lsn"
        | "flushed_lsn"
        | "latest_end_lsn" => wal_lsn_position(value),
        "backend_start"
        | "reply_time"
        | "inactive_since"
        | "last_replay_commit_at"
        | "last_msg_send_time"
        | "last_msg_receipt_time"
        | "latest_end_time"
        | "observed_at" => crate::parse_utc_instant(value).is_ok(),
        "io_error_at_without_offset"
        | "sql_error_at_without_offset"
        | "source_last_event_at_without_offset"
        | "applied_last_event_at_without_offset" => local_clock(value),
        "write_lag" | "flush_lag" | "replay_lag" => interval(value),
        "behind_native"
        | "kept_native"
        | "safe_wal_size_native"
        | "lag_s_native"
        | "write_lag_s_native"
        | "flush_lag_s_native"
        | "inactive_s_native"
        | "since_replay_native"
        | "delay_s_native" => value.parse::<f64>().is_ok_and(f64::is_finite),
        "column_availability" => visibility(value, COLUMN_AVAILABILITY),
        "replay_pause_access" => visibility(value, &["paused", "requested", "state"]),
        "withheld_fields" => value.split(',').all(named_replication_property),
        _ => return None,
    })
}

const COLUMN_AVAILABILITY: &[&str] = &[
    "reply_time",
    "wal_status",
    "safe_wal_size",
    "two_phase",
    "two_phase_at",
    "conflicting",
    "inactive_since",
    "invalidation_reason",
    "failover",
    "synced",
    "receiver_received_lsn",
    "written_lsn",
    "flushed_lsn",
    "replay_pause_state",
];

fn visibility(value: &str, fields: &[&str]) -> bool {
    serde_json::from_str::<BTreeMap<String, serde_json::Value>>(value).is_ok_and(|values| {
        values.iter().all(|(name, value)| fields.contains(&name.as_str()) && (value.is_boolean() || value.is_null()))
    })
}

fn wal_lsn_position(value: &str) -> bool {
    value.split_once('/').is_some_and(|(high, low)| {
        [high, low]
            .into_iter()
            .all(|part| (1..=8).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_hexdigit()))
    })
}

fn local_clock(value: &str) -> bool {
    matches!(crate::time::parse_clock(value), Some(crate::time::Clock::Local(_)))
        // MySQL dates a replication error as `YYMMDD`.
        || chrono::NaiveDateTime::parse_from_str(value, "%y%m%d %H:%M:%S").is_ok()
        || matches!(value, "000000 00:00:00" | "0000-00-00 00:00:00")
}

fn interval(value: &str) -> bool {
    let scalar = value.replace(" days ", " ").replace(" day ", " ");
    scalar.contains(':')
        && scalar.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b':' | b'.' | b' ' | b'-' | b'+'))
}

pub type MeasuredResourceSample<Role> =
    crate::resources::ResourceSample<Option<Box<crate::resources::ResourceMeasurement<Role>>>>;

pub fn redact_resource_samples<Role>(
    mut samples: Vec<MeasuredResourceSample<Role>>,
) -> Result<Vec<MeasuredResourceSample<Role>>> {
    if samples.iter().any(|sample| !sample.has_consistent_measurement()) {
        return Err(CollectionStop::InvalidPage.error());
    }
    for sample in &mut samples {
        if let Some(measurement) = &mut sample.measurement {
            redact_resource_measurement_fields(&mut measurement.replica_id, &mut measurement.metrics);
        }
    }
    samples
        .iter()
        .all(crate::resources::ResourceSample::has_consistent_measurement)
        .then_some(samples)
        .ok_or_else(|| CollectionStop::InvalidPage.error())
}

pub fn redact_space_usage(space: &mut crate::resources::SpaceUsage) {
    space.origin = None;
    hide_secrets(std::iter::once(&mut space.name).chain(space.parts.iter_mut().map(|part| &mut part.name)));
}

pub fn redact_deadlock_report(report: &mut crate::deadlock::DeadlockReport, profile: &crate::Profile) {
    hide_secrets([&mut report.source]);
    report.counted_since = report.counted_since.take().filter(|at| is_valid_timestamp(at));
    for deadlock in &mut report.deadlocks {
        crate::deadlock::redact_in(deadlock, profile);
    }
    if let Some(note) = &mut report.note {
        note.share(profile.grammar());
    }
}

#[cfg(feature = "native-profile")]
pub fn redact_pressure_signal(signal: &mut crate::resources::Signal, profile: &crate::Profile) {
    signal.redact_label(profile.grammar(), |key, scope| profile.scoped_signal_label(key, scope));
    if let Some(healthy) = &mut signal.healthy {
        healthy.share(profile.grammar());
    }
}

pub fn redact_replica_status(
    replica: &mut crate::resources::Replica,
    names: ReplicaStatuses,
    known_error: impl FnOnce(&str) -> Option<String>,
) {
    keep_declared(&mut replica.state, names.states);
    keep_declared(&mut replica.sync, names.sync_modes);
    keep_declared(&mut replica.wal_status, names.wal_states);
    if let Some(error) = &mut replica.error {
        *error = known_error(error).unwrap_or_else(|| "…".into());
    }
}

/// The caller shares each engine's own readings with their evidence.
#[cfg(feature = "native-profile")]
pub fn redact_pressure(
    pressure: &mut crate::resources::Pressure,
    selected: &str,
    profile: &crate::Profile,
    replica_statuses: impl Fn(crate::resources::ReplicaRole) -> ReplicaStatuses,
    known_error: impl Fn(&str) -> Option<String>,
) {
    pressure.redact_names(selected);
    if let Some(transaction) = &mut pressure.oldest_transaction {
        keep_declared(&mut transaction.state, profile.session_states());
    }
    for signal in &mut pressure.signals {
        redact_pressure_signal(signal, profile);
    }
    for replica in &mut pressure.replicas {
        redact_replica_status(replica, replica_statuses(replica.role), &known_error);
    }
}

/// Every setting is shown. Only a password inside a value is cut.
pub fn redact_catalog_settings(settings: &mut [crate::catalog::Setting]) {
    for setting in settings {
        hide_secrets(std::iter::once(&mut setting.value).chain(&mut setting.default_value));
    }
}

pub fn redact_partition_parent(partition_of: &mut Option<String>, grammar: &crate::dialect::grammar::GrammarProfile) {
    if let Some(parent) = partition_of {
        *parent = crate::sql::redact_identifier_chain_for_grammar(parent, grammar).unwrap_or_else(|| "…".into());
    }
}

pub fn sanitize_partition_expiry(
    facts: &crate::catalog::PartitionExpiryFacts,
    grammar: &crate::dialect::grammar::GrammarProfile,
) -> Option<crate::catalog::PartitionExpiryFacts> {
    if !facts.is_valid() {
        return None;
    }
    let parent = crate::sql::redact_identifier_chain_for_grammar(&facts.parent, grammar)?;
    let last_part = crate::sql::redact_identifier_chain_for_grammar(&facts.last_part, grammar)?;
    let sanitized = crate::catalog::PartitionExpiryFacts {
        parent,
        parts: facts.parts,
        last_part,
        ends_on: facts.ends_on.clone(),
        days_remaining: facts.days_remaining,
    };
    sanitized.is_valid().then_some(sanitized)
}

pub fn redact_table_storage_partitions(
    storage: &mut crate::catalog::TableStorage,
    grammar: &crate::dialect::grammar::GrammarProfile,
) {
    storage.partition_expiry = None;
    crate::catalog::options::rewrite_partition_bounds(&mut storage.options, |bound| {
        crate::sql::redact_partition_bound_for_grammar(bound, grammar)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::MessageValue;
    use crate::identity::{BaselinePurpose, NativeActivityIdentity};
    use crate::measurement::CounterUnit;
    use crate::native_counters::{CounterNature, MeasurementValue, NativeCounterSample};
    use crate::{EngineId, MeasurementScope};

    #[test]
    fn a_shared_baseline_names_its_scan_and_its_server() {
        let owner = EngineId::from_static("fixture-owner");
        let node = "01234567-89ab-cdef-0123-456789abcdef";
        let mut baseline = BaselineReference {
            purpose: BaselinePurpose::WorkloadTrend,
            scan: ScanReference {
                id: Some("scan-private-9".into()),
                taken_at: "2026-01-01T00:00:00Z".into(),
                database: Some(DatabaseIdentity::file(owner.clone(), "shop", "/var/private/shop.db".into())),
            },
            measurement: Some(MeasurementContext {
                database: DatabaseIdentity {
                    engine: owner,
                    database: "shop".into(),
                    location: DatabaseLocation::Socket { directory: "/run/private".into(), port: 5432 },
                    incarnation: None,
                },
                population: Some(NativeIdentity::new("pop-7").qualified("host", "node-a")),
                source: MeasurementSource::Named(format!("node {node} role 12345")),
                scope: MeasurementScope::Database,
                period: crate::MeasurementPeriod::Unknown,
                reset: ResetMarker::Unknown,
            }),
        };
        let original = baseline.clone();
        redact_baseline(&mut baseline);
        assert_eq!(baseline, original);
    }

    #[test]
    fn resource_counters_and_native_replication_redact_cleanly() {
        let sample = NativeCounterSet {
            identity: NativeIdentity::new("private-obj").qualified("secret_q", "secret_v"),
            scope: MeasurementScope::Server,
            counters: vec![NativeCounterSample {
                key: "private_key".into(),
                native_object: "PrivateObject".into(),
                native_name: "PrivateCounter".into(),
                native_instance: Some("inst-1".into()),
                native_type: Some("custom_type".into()),
                scope: MeasurementScope::Server,
                unit: CounterUnit::Count,
                nature: CounterNature::Cumulative,
                value: MeasurementValue::count(42),
                reset: ResetMarker::Generation("boot-1".into()),
            }],
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            properties: BTreeMap::from([
                ("owner".into(), "private-owner".into()),
                ("source".into(), "Server=db1;Password=Sup3rS3cret".into()),
            ]),
        };
        let redacted = redact_resource_counters(vec![sample], |name| name == "source").unwrap();
        let wire = serde_json::to_string(&redacted).unwrap();
        for name in ["private-obj", "secret_q", "secret_v", "PrivateObject", "inst-1", "boot-1", "db1"] {
            assert!(wire.contains(name), "hid {name}");
        }
        assert!(!wire.contains("private-owner"), "nobody has vouched for the value of this property");
        assert!(!wire.contains("Sup3rS3cret"));

        let mut repl = NativeReplicationSample::new(NativeCounterSet {
            identity: NativeIdentity::new("sender-1")
                .qualified("native_id", "9001")
                .qualified("backend_start", "2026-01-01T00:00:00Z"),
            scope: MeasurementScope::Server,
            counters: vec![NativeCounterSample {
                key: "write_lag_bytes".into(),
                native_object: "replication_sender".into(),
                native_name: "write_lag_bytes".into(),
                native_instance: Some("slot-alpha".into()),
                native_type: None,
                scope: MeasurementScope::Server,
                unit: CounterUnit::Bytes,
                nature: CounterNature::Gauge,
                value: MeasurementValue::count(1024),
                reset: ResetMarker::Unknown,
            }],
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            properties: BTreeMap::from([
                ("kind".into(), "sender".into()),
                ("state".into(), "streaming".into()),
                ("sent_lsn".into(), "0/16B3748".into()),
                ("slot_name".into(), "private_slot".into()),
                ("active_pid".into(), "9001".into()),
                ("unvouched".into(), "customer-804512".into()),
            ]),
        })
        .unwrap();
        repl.session = Some(NativeActivityIdentity { id: "9001".into(), generation: "2026-01-01T00:00:00Z".into() });
        repl.slot_name = Some("private_slot".into());

        redact_native_replication_sample(&mut repl).unwrap();
        assert_eq!(repl.measurements.properties.get("state").map(String::as_str), Some("streaming"));
        assert_eq!(repl.measurements.properties.get("sent_lsn").map(String::as_str), Some("0/16B3748"));
        assert_eq!(repl.measurements.properties.get("active_pid").map(String::as_str), Some("9001"));
        assert_eq!(repl.measurements.properties.get("slot_name").map(String::as_str), Some("private_slot"));
        assert_ne!(repl.measurements.properties.get("unvouched").map(String::as_str), Some("customer-804512"));
        assert_eq!(repl.slot_name.as_deref(), Some("private_slot"));
        assert!(repl.is_valid());
    }

    #[test]
    fn redact_recorded_value_validates_timestamps_date_spans_and_digits() {
        let mask_all = |_: &str| "…".to_owned();

        let mut valid_ts = MessageValue::Timestamp("2020-01-01T10:00:00Z".into());
        redact_recorded_value(&mut valid_ts, &mask_all);
        assert_eq!(valid_ts, MessageValue::Timestamp("2020-01-01T10:00:00Z".into()));

        let mut tampered_ts = MessageValue::Timestamp("CANARY_TS_999".into());
        redact_recorded_value(&mut tampered_ts, &mask_all);
        assert_eq!(tampered_ts, MessageValue::Timestamp(REDACTED_PLACEHOLDER.into()));

        let mut tampered_span =
            MessageValue::DateSpan { from: "2020-01-01T10:00:00Z".into(), to: "CANARY_SPAN_999".into() };
        redact_recorded_value(&mut tampered_span, &mask_all);
        assert_eq!(
            tampered_span,
            MessageValue::DateSpan { from: "2020-01-01T10:00:00Z".into(), to: REDACTED_PLACEHOLDER.into() }
        );

        let mut valid_digits = MessageValue::Digits("12.345".into());
        redact_recorded_value(&mut valid_digits, &mask_all);
        assert_eq!(valid_digits, MessageValue::Digits("12.345".into()));

        let mut max_digits = MessageValue::Digits("9".repeat(39));
        redact_recorded_value(&mut max_digits, &mask_all);
        assert_eq!(max_digits, MessageValue::Digits("9".repeat(39)));

        for bad in ["CANARY_DIGITS_999".to_owned(), "1".repeat(40), format!("{}.{}", "1".repeat(20), "2".repeat(20))] {
            let mut tampered_digits = MessageValue::Digits(bad);
            redact_recorded_value(&mut tampered_digits, &mask_all);
            assert_eq!(tampered_digits, MessageValue::Digits(REDACTED_PLACEHOLDER.into()));
        }
    }

    #[test]
    fn is_valid_digits_and_is_valid_timestamp_enforce_tight_bounds_and_calendar_ranges() {
        assert!(is_valid_digits("0"));
        assert!(is_valid_digits("-42"));
        assert!(is_valid_digits("123456.789"));
        assert!(is_valid_digits(&"9".repeat(39)));
        assert!(!is_valid_digits(""));
        assert!(!is_valid_digits("-"));
        assert!(!is_valid_digits("123."));
        assert!(!is_valid_digits(".45"));
        assert!(!is_valid_digits(&"9".repeat(40)));
        assert!(!is_valid_digits(&format!("{}.{}", "9".repeat(20), "9".repeat(20))));

        assert!(is_valid_timestamp("2026-02-28T23:59:59Z"));
        assert!(is_valid_timestamp("2024-02-29T23:59:59.123456789+05:30"));
        assert!(is_valid_timestamp("2026-10-24 06:52:49.123456"));
        assert!(is_valid_timestamp("2026-10-24 06:52"));
        assert!(is_valid_timestamp("2026-10-24"));
        assert!(is_valid_timestamp("06:52"));
        for bad in [
            "2026-02-29",
            "orders-873",
            "2026-10-24 24:00",
            "24:00",
            "order",
            "2026-10-24T06:5é",
            "9999-99-99T99:99:99Z",
            "2026-00-10T00:00:00Z",
            "2026-13-10T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:00.1234567891Z",
            "2026-01-01T00:00:00+24:00",
            "2026-01-01T00:00:00-00:60",
        ] {
            assert!(!is_valid_timestamp(bad), "invalid timestamp `{bad}` was accepted");
        }
    }

    #[cfg(all(not(culprit_browser_catalog), feature = "locales"))]
    #[test]
    fn tuning_code_select_keys_exist_in_every_shipped_locale() {
        let langs = crate::i18n::languages();
        assert!(langs.len() >= 9, "expected all 9 shipped locales, got {}", langs.len());
        for lang in &langs {
            for key in ["view.tuning.failure_code", "view.tuning.option_reason_code"] {
                assert!(lang.message(key).is_some(), "locale `{}` is missing catalog key `{key}`", lang.code);
            }
        }
    }
}

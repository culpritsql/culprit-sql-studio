//! Bounded native replication status and its field aliases.

use std::collections::BTreeMap;

use culprit_model::{
    Counter, EngineOwners, MeasurementScope, NativeIdentity, Result,
    measurement::CounterUnit as WireUnit,
    native_counters::{CounterNature, NativeCounterSample, NativeCounterSet},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{invalid, label, reads::Flavor};

/// A database capture may record both MySQL and MariaDB native replication observations.
pub fn owns_database_replication(owner: &culprit_model::EngineId) -> bool {
    *owner == crate::ID
}

pub const IO_SOURCE_ERROR_PROPERTY: &str = "last_io_source_error";
pub const PURGED_REQUIRED_GTIDS: &str = "ER_SOURCE_HAS_PURGED_REQUIRED_GTIDS";

/// The transport decodes values without retaining an entire SHOW row.
pub trait StatusColumns {
    fn has_column(&self, name: &str) -> bool;
    fn text(&self, name: &str) -> Result<Option<String>>;
    fn unsigned(&self, name: &str) -> Result<Option<u64>>;
    fn bytes(&self, name: &str) -> Option<&[u8]>;
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ReplicationRow {
    pub properties: BTreeMap<String, String>,
    pub counters: Vec<ReplicationCounter>,
}

impl ReplicationRow {
    pub fn decode(row: &impl StatusColumns, flavor: Flavor) -> Result<Self> {
        let mut properties = properties(row)?;
        if !properties.contains_key("channel") {
            return Err(invalid());
        }
        if flavor == Flavor::Mysql && reports_purged_gtids(row) {
            properties.insert(IO_SOURCE_ERROR_PROPERTY.into(), PURGED_REQUIRED_GTIDS.into());
        }
        Ok(Self { properties, counters: counters(row)? })
    }

    pub fn into_counter_set(self) -> Result<NativeCounterSet> {
        let channel = self.properties.get("channel").ok_or_else(invalid)?;
        let identity = NativeIdentity::new(serde_json::to_string(channel).map_err(|_| invalid())?);
        let scope = MeasurementScope::Server;
        let counters = self
            .counters
            .into_iter()
            .map(|counter| {
                let unit = match counter.unit {
                    CounterUnit::Bytes => WireUnit::Bytes,
                    CounterUnit::Count => WireUnit::Count,
                    CounterUnit::Seconds => WireUnit::Seconds,
                };
                let mut sample = NativeCounterSample::gauge(
                    &counter.key,
                    counter.value.get(),
                    unit,
                    scope,
                    crate::replication_trends::CHANNEL_SOURCE,
                    &counter.native_field,
                );
                if counter.cumulative {
                    sample.nature = CounterNature::Cumulative;
                }
                sample
            })
            .collect();
        let data = NativeCounterSet {
            identity,
            scope,
            properties: self.properties,
            counters,
            ratios: vec![],
            ratio_gaps: vec![],
        };
        data.is_valid().then_some(data).ok_or_else(invalid)
    }

    pub fn is_valid(&self) -> bool {
        self.properties.get("channel").is_some_and(|channel| channel.is_empty() || label(channel))
            && self.properties.iter().all(|(name, value)| known_property(name) && value.len() <= MAX_PROPERTY_BYTES)
            && self.counters.len() <= GAUGES.len() + TOTALS.len()
    }

    /// Keep counters and native status flags. Free-form text and filter values stay private.
    pub fn into_shared(mut self, mask_name: impl Fn(&str) -> String) -> Self {
        self.properties.retain(|name, _| !FILTER_FIELDS.contains(&name.as_str()));
        for (name, value) in &mut self.properties {
            let public = match name.as_str() {
                "io_running" => matches!(value.as_str(), "Yes" | "No" | "Connecting"),
                "sql_running" => matches!(value.as_str(), "Yes" | "No"),
                "withheld_fields" => value.split(',').all(|field| FILTER_FIELDS.contains(&field)),
                _ => false,
            };
            if !value.is_empty() && !public {
                *value = mask_name(value);
            }
        }
        self
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ReplicationCounter {
    pub key: String,
    pub native_field: String,
    pub value: Counter,
    pub unit: CounterUnit,
    pub cumulative: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum CounterUnit {
    Bytes,
    Count,
    Seconds,
}

use CounterUnit::{Bytes, Count, Seconds};

const REQUIRED_PROPERTIES: &[(&str, &[&str])] = &[
    ("channel", &["channel_name", "connection_name"]),
    ("source_host", &["source_host", "master_host"]),
    ("io_running", &["replica_io_running", "slave_io_running"]),
    ("sql_running", &["replica_sql_running", "slave_sql_running"]),
];

const OPTIONAL_PROPERTIES: &[(&str, &[&str])] = &[
    ("io_state", &["replica_io_state", "slave_io_state"]),
    ("sql_running_state", &["replica_sql_running_state", "slave_sql_running_state"]),
    ("sql_state", &["slave_sql_state"]),
    ("source_uuid", &["source_uuid", "master_uuid"]),
    ("source_log_file", &["source_log_file", "master_log_file"]),
    ("relay_source_log_file", &["relay_source_log_file", "relay_master_log_file"]),
    ("relay_log_file", &["relay_log_file"]),
    ("until_condition", &["until_condition"]),
    ("until_log_file", &["until_log_file"]),
    ("using_gtid", &["using_gtid"]),
    ("parallel_mode", &["parallel_mode"]),
];

const CLOCKS: &[(&str, &str, bool)] = &[
    ("io_error_at_without_offset", "last_io_error_timestamp", true),
    ("sql_error_at_without_offset", "last_sql_error_timestamp", true),
    ("source_last_event_at_without_offset", "master_last_event_time", false),
    ("applied_last_event_at_without_offset", "slave_last_event_time", false),
];

const GAUGES: &[(&str, &[&str], CounterUnit)] = &[
    ("lag-seconds", &["seconds_behind_source", "seconds_behind_master"], Seconds),
    ("configured-delay", &["sql_delay"], Seconds),
    ("remaining-delay", &["sql_remaining_delay"], Seconds),
    ("relay-log-bytes", &["relay_log_space"], Bytes),
    ("received-source-log-position", &["read_source_log_pos", "read_master_log_pos"], Bytes),
    ("executed-source-log-position", &["exec_source_log_pos", "exec_master_log_pos"], Bytes),
    ("relay-log-position", &["relay_log_pos"], Bytes),
    ("until-log-position", &["until_log_pos"], Bytes),
    ("skip-counter", &["skip_counter"], Count),
    ("io-error-code", &["last_io_errno"], Count),
    ("sql-error-code", &["last_sql_errno"], Count),
    ("source-server-id", &["source_server_id", "master_server_id"], Count),
    ("source-port", &["source_port", "master_port"], Count),
    ("connect-retry-seconds", &["connect_retry"], Seconds),
    ("source-retry-count", &["source_retry_count", "master_retry_count"], Count),
    ("auto-position", &["auto_position"], Count),
    ("max-relay-log-bytes", &["max_relay_log_size"], Bytes),
];

const TOTALS: &[(&str, &str)] = &[
    ("ddl-groups", "slave_ddl_groups"),
    ("non-transactional-groups", "slave_non_transactional_groups"),
    ("transactional-groups", "slave_transactional_groups"),
    ("retried-transactions", "retried_transactions"),
    ("executed-log-entries", "executed_log_entries"),
    ("received-heartbeats", "slave_received_heartbeats"),
];

/// Only a native field that supplies this specific portable counter may accompany its key.
pub fn declares_counter(key: &str, native_name: &str) -> bool {
    GAUGES.iter().any(|(name, columns, _)| *name == key && columns.contains(&native_name))
        || TOTALS.contains(&(key, native_name))
}

fn known_property(name: &str) -> bool {
    REQUIRED_PROPERTIES.iter().chain(OPTIONAL_PROPERTIES).any(|(key, _)| *key == name)
        || CLOCKS.iter().any(|(key, _, _)| *key == name)
        || FILTER_FIELDS.contains(&name)
        || name == "withheld_fields"
}

const MAX_PROPERTY_BYTES: usize = 2_048;
const FILTER_FIELDS: &[&str] = &[
    "replicate_do_db",
    "replicate_ignore_db",
    "replicate_do_table",
    "replicate_ignore_table",
    "replicate_wild_do_table",
    "replicate_wild_ignore_table",
    "replicate_ignore_server_ids",
    "replicate_rewrite_db",
    "replicate_do_domain_ids",
    "replicate_ignore_domain_ids",
];

fn column<'a>(row: &impl StatusColumns, names: &'a [&str]) -> Option<&'a str> {
    names.iter().copied().find(|name| row.has_column(name))
}

fn properties(row: &impl StatusColumns) -> Result<BTreeMap<String, String>> {
    let mut properties = BTreeMap::new();
    for &(name, alternatives) in REQUIRED_PROPERTIES {
        let field = column(row, alternatives).ok_or_else(invalid)?;
        if let Some(value) = row.text(field)? {
            insert(&mut properties, name, value)?;
        }
    }
    for &(name, alternatives) in OPTIONAL_PROPERTIES {
        if let Some(field) = column(row, alternatives)
            && let Some(value) = row.text(field)?
        {
            insert(&mut properties, name, value)?;
        }
    }
    for &(name, field, compact) in CLOCKS {
        if row.has_column(field)
            && let Some(value) = row.text(field)?
            && !value.is_empty()
        {
            if !native_timestamp(&value, compact) {
                return Err(invalid());
            }
            // SHOW supplies no offset. Preserve its representation, including MySQL's two-digit year;
            // neither the collector UTC bounds nor a source/replica clock difference qualifies it as UTC.
            insert(&mut properties, name, value)?;
        }
    }
    let mut withheld = Vec::new();
    for &field in FILTER_FIELDS {
        if row.has_column(field)
            && let Some(value) = row.text(field)?
        {
            if value.len() <= MAX_PROPERTY_BYTES {
                properties.insert(field.into(), value);
            } else {
                // Presence is positive evidence; a truncated rule is not the configured native rule.
                withheld.push(field);
            }
        }
    }
    if !withheld.is_empty() {
        properties.insert("withheld_fields".into(), withheld.join(","));
    }
    Ok(properties)
}

fn insert(properties: &mut BTreeMap<String, String>, name: &str, value: String) -> Result<()> {
    if value.len() > MAX_PROPERTY_BYTES || value.chars().any(char::is_control) {
        return Err(invalid());
    }
    properties.insert(name.into(), value);
    Ok(())
}

fn native_timestamp(value: &str, compact: bool) -> bool {
    let separators: &[(usize, u8)] = if compact {
        &[(6, b' '), (9, b':'), (12, b':')]
    } else {
        &[(4, b'-'), (7, b'-'), (10, b' '), (13, b':'), (16, b':')]
    };
    let expected_length = if compact { 15 } else { 19 };
    value.len() == expected_length
        && value.bytes().enumerate().all(|(index, byte)| {
            separators
                .iter()
                .find(|(position, _)| index == *position)
                .map_or_else(|| byte.is_ascii_digit(), |(_, expected)| byte == *expected)
        })
}

fn counters(row: &impl StatusColumns) -> Result<Vec<ReplicationCounter>> {
    let mut counters = Vec::new();
    for &(name, alternatives, unit) in GAUGES {
        append(row, &mut counters, name, alternatives, unit, false)?;
    }
    // These MariaDB ALL-channel fields are recorded totals with source-specific reset lifetimes. In
    // particular received heartbeats need not reset on thread restart. Uptime proves none of their resets.
    for &(name, native_name) in TOTALS {
        append(row, &mut counters, name, &[native_name], Count, true)?;
    }
    Ok(counters)
}

fn append(
    row: &impl StatusColumns,
    counters: &mut Vec<ReplicationCounter>,
    name: &str,
    alternatives: &[&str],
    unit: CounterUnit,
    cumulative: bool,
) -> Result<()> {
    if let Some(field) = column(row, alternatives)
        && let Some(value) = row.unsigned(field)?
    {
        if matches!(name, "io-error-code" | "sql-error-code") && value > u64::from(u32::MAX) {
            return Err(invalid());
        }
        counters.push(ReplicationCounter {
            key: name.into(),
            native_field: field.into(),
            value: Counter::new(value),
            unit,
            cumulative,
        });
    }
    Ok(())
}

fn reports_purged_gtids(row: &impl StatusColumns) -> bool {
    if !matches!(row.unsigned("last_io_errno"), Ok(Some(1236 | 13114))) {
        return false;
    }
    let Some(message) = row.bytes("last_io_error") else { return false };
    let Some(reason) = message
        .strip_prefix(b"Got fatal error 1236 from source when reading data from binary log: '")
        .or_else(|| message.strip_prefix(b"Got fatal error 1236 from master when reading data from binary log: '"))
    else {
        return false;
    };
    // The trailing server-supplied GTID list can be truncated. Neither that list nor the raw
    // diagnostic crosses the adapter boundary. An unfamiliar translation keeps the numeric failure.
    reason.starts_with(b"Cannot replicate because the source purged required binary logs. Replicate the missing transactions from elsewhere,")
        || reason.starts_with(b"The slave is connecting using CHANGE MASTER TO MASTER_AUTO_POSITION = 1, but the master has purged binary logs containing GTIDs that the slave requires. Replicate the missing transactions from elsewhere,")
}

pub const CHANNEL_ROW: &str = "replication-channels";

pub fn view_owner(name: &str) -> Option<culprit_model::EngineId> {
    (name == CHANNEL_ROW).then_some(crate::ID)
}

mod trend;
pub use trend::CHANNEL_TREND;

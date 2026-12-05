//! Preserve native replication measurements and slot state without inferring a catch-up time.

use culprit_check_kit::replication::{
    Details, NativeSample, ReplicationCondition, ReplicationField, ReplicationFieldGroup, counter, measurement, native,
    property,
};
use culprit_model::{MeasurementScope, t};

#[derive(Clone, Copy)]
enum Family {
    Sender,
    Standby,
    Slot,
}

impl Family {
    fn of(sample: &NativeSample) -> Option<Self> {
        if sample.scope != MeasurementScope::Server {
            return None;
        }
        match (sample.source, property(sample, "kind")?) {
            ("pg_stat_replication", "sender") => Some(Self::Sender),
            ("pg_recovery", "standby") => Some(Self::Standby),
            ("pg_replication_slots", "slot") => Some(Self::Slot),
            _ => None,
        }
    }
}

/// Native state classification is cheap enough to inspect every retained point before limiting presentation.
pub fn conditions(sample: &NativeSample) -> Option<Vec<ReplicationCondition>> {
    let mut conditions = Vec::new();
    match Family::of(sample)? {
        Family::Sender => {}
        Family::Standby => {
            if property(sample, "receiver") == Some("stopped") {
                conditions.push(ReplicationCondition::ReceiverStopped);
            }
            if replay_is_paused(sample) {
                conditions.push(ReplicationCondition::ReplayPaused);
            }
        }
        Family::Slot => {
            if property(sample, "wal_status") == Some("lost")
                || property(sample, "invalidation_reason").is_some_and(|reason| !reason.is_empty())
                || property(sample, "conflicting") == Some("true")
            {
                conditions.push(ReplicationCondition::SlotInvalid);
            }
            if property(sample, "wal_status") == Some("unreserved") {
                conditions.push(ReplicationCondition::WalUnreserved);
            }
        }
    }
    Some(conditions)
}

pub fn explain(sample: &NativeSample) -> Option<Details> {
    let family = Family::of(sample)?;
    let mut result = match family {
        Family::Sender => sender(sample),
        Family::Standby => standby(sample),
        Family::Slot => slot(sample),
    };
    result.conditions = conditions(sample)?;
    result.groups.push(observation_context(sample));
    Some(result)
}

fn sender(sample: &NativeSample) -> Details {
    let mut result = Details::new(
        sample.scope,
        t!("view.replication.postgres.sender.title"),
        t!("view.replication.postgres.sender.explanation"),
    );
    result.fields = vec![
        field(sample, "name", t!("view.replication.postgres.name")),
        field(sample, "state", t!("view.replication.postgres.sender_state")),
        field(sample, "sync_state", t!("view.replication.postgres.sync_state")),
        field(sample, "sync_priority", t!("view.replication.postgres.sync_priority")),
        field(sample, "database", t!("view.replication.postgres.database")),
        field(sample, "database_oid", t!("view.replication.postgres.database_oid")),
        field(sample, "backend_xmin", t!("view.replication.postgres.backend_xmin")),
    ];
    result.groups = vec![
        group(
            t!("view.replication.postgres.positions"),
            vec![
                field(sample, "current_lsn", t!("view.replication.postgres.current_lsn")),
                field(sample, "sent_lsn", t!("view.replication.postgres.sent_lsn")),
                field(sample, "write_lsn", t!("view.replication.postgres.write_lsn")),
                field(sample, "flush_lsn", t!("view.replication.postgres.flush_lsn")),
                field(sample, "replay_lsn", t!("view.replication.postgres.replay_lsn")),
                distance(sample, "behind", t!("view.replication.postgres.sender_distance")),
            ],
        ),
        group(
            t!("view.replication.postgres.acknowledgements"),
            vec![
                field(sample, "write_lag", t!("view.replication.postgres.write_lag")),
                field(sample, "flush_lag", t!("view.replication.postgres.flush_lag")),
                field(sample, "replay_lag", t!("view.replication.postgres.replay_lag")),
                field(sample, "reply_time", t!("view.replication.postgres.reply_time")),
            ],
        ),
    ];
    result.investigation = t!("view.replication.postgres.sender.investigate");
    result.verify = t!("view.replication.postgres.sender.verify");
    result
}

fn standby(sample: &NativeSample) -> Details {
    let mut result = Details::new(
        sample.scope,
        t!("view.replication.postgres.standby.title"),
        t!("view.replication.postgres.standby.explanation"),
    );
    result.fields = vec![
        field(sample, "receiver", t!("view.replication.postgres.receiver_state")),
        field(sample, "slot_name", t!("view.replication.postgres.slot_name")),
        field(sample, "streaming_configured", t!("view.replication.postgres.streaming_configured")),
        field(sample, "replay_pause_state", t!("view.replication.postgres.replay_pause_state")),
        field(sample, "replay_pause_requested", t!("view.replication.postgres.replay_pause_requested")),
        field(sample, "replay_paused", t!("view.replication.postgres.replay_paused")),
        counter("delay_s", t!("view.replication.postgres.apply_delay"), measurement(sample, "delay_s")),
    ];
    result.groups = vec![
        group(
            t!("view.replication.postgres.positions"),
            vec![
                field(sample, "receive_start_lsn", t!("view.replication.postgres.receive_start_lsn")),
                field(sample, "receive_start_tli", t!("view.replication.postgres.receive_start_tli")),
                field(sample, "receive_lsn", t!("view.replication.postgres.receive_lsn")),
                field(sample, "receiver_received_lsn", t!("view.replication.postgres.receiver_received_lsn")),
                field(sample, "written_lsn", t!("view.replication.postgres.written_lsn")),
                field(sample, "flushed_lsn", t!("view.replication.postgres.flushed_lsn")),
                field(sample, "received_tli", t!("view.replication.postgres.received_tli")),
                field(sample, "replay_lsn", t!("view.replication.postgres.replay_lsn")),
                field(sample, "latest_end_lsn", t!("view.replication.postgres.latest_end_lsn")),
                distance(sample, "behind", t!("view.replication.postgres.apply_distance")),
            ],
        ),
        group(
            t!("view.replication.postgres.native_clocks"),
            vec![
                field(sample, "last_msg_send_time", t!("view.replication.postgres.last_msg_send_time")),
                field(sample, "last_msg_receipt_time", t!("view.replication.postgres.last_msg_receipt_time")),
                field(sample, "latest_end_time", t!("view.replication.postgres.latest_end_time")),
                field(sample, "last_replay_commit_at", t!("view.replication.postgres.last_replay_commit_at")),
                counter(
                    "since_replay",
                    t!("view.replication.postgres.since_replay"),
                    measurement(sample, "since_replay"),
                ),
            ],
        ),
    ];
    result.investigation = t!("view.replication.postgres.standby.investigate");
    result.verify = t!("view.replication.postgres.standby.verify");
    result
}

fn slot(sample: &NativeSample) -> Details {
    let synced = property(sample, "synced") == Some("true");
    let mut result = Details::new(
        sample.scope,
        t!("view.replication.postgres.slot.title"),
        if synced {
            t!("view.replication.postgres.slot.synced_explanation")
        } else {
            t!("view.replication.postgres.slot.explanation")
        },
    );
    result.fields = vec![
        field(sample, "slot_name", t!("view.replication.postgres.slot_name")),
        field(sample, "slot_type", t!("view.replication.postgres.slot_type")),
        field(sample, "plugin", t!("view.replication.postgres.plugin")),
        field(sample, "temporary", t!("view.replication.postgres.temporary")),
        field(sample, "active", t!("view.replication.postgres.active")),
        field(sample, "database", t!("view.replication.postgres.database")),
        field(sample, "database_oid", t!("view.replication.postgres.database_oid")),
    ];
    result.groups = vec![
        group(
            t!("view.replication.postgres.retention"),
            vec![
                field(sample, "restart_lsn", t!("view.replication.postgres.restart_lsn")),
                field(sample, "confirmed_flush_lsn", t!("view.replication.postgres.confirmed_flush_lsn")),
                distance(sample, "kept", t!("view.replication.postgres.kept")),
                field(sample, "wal_status", t!("view.replication.postgres.wal_status")),
                counter(
                    "safe_wal_size",
                    t!("view.replication.postgres.safe_wal_size"),
                    measurement(sample, "safe_wal_size"),
                ),
                field(sample, "xmin", t!("view.replication.postgres.xmin")),
                field(sample, "catalog_xmin", t!("view.replication.postgres.catalog_xmin")),
            ],
        ),
        group(
            t!("view.replication.postgres.slot_readiness"),
            vec![
                field(sample, "conflicting", t!("view.replication.postgres.conflicting")),
                field(sample, "invalidation_reason", t!("view.replication.postgres.invalidation_reason")),
                field(sample, "failover", t!("view.replication.postgres.failover")),
                field(sample, "synced", t!("view.replication.postgres.synced")),
                field(sample, "two_phase", t!("view.replication.postgres.two_phase")),
                field(sample, "two_phase_at", t!("view.replication.postgres.two_phase_at")),
                field(
                    sample,
                    "inactive_since",
                    if synced {
                        t!("view.replication.postgres.sync_stopped_at")
                    } else {
                        t!("view.replication.postgres.inactive_since")
                    },
                ),
                counter(
                    "inactive_s",
                    if synced {
                        t!("view.replication.postgres.sync_stopped_age")
                    } else {
                        t!("view.replication.postgres.inactive_s")
                    },
                    measurement(sample, "inactive_s"),
                ),
            ],
        ),
    ];
    result.investigation = t!("view.replication.postgres.slot.investigate");
    result.verify = t!("view.replication.postgres.slot.verify");
    result
}

fn observation_context(sample: &NativeSample) -> ReplicationFieldGroup {
    let mut fields = vec![
        field(sample, "active_pid", t!("view.replication.postgres.active_pid")),
        field(sample, "backend_start", t!("view.replication.postgres.backend_start")),
        field(sample, "observed_at", t!("view.replication.postgres.observed_at")),
        field(sample, "server_version_num", t!("view.replication.postgres.server_version_num")),
        field(sample, "full_visibility", t!("view.replication.postgres.full_visibility")),
    ];
    // Unsupported columns, supported native NULLs and denied functions remain distinct facts.
    match property(sample, "kind") {
        Some("sender") => {
            fields.push(column(sample, "reply_time", t!("view.replication.postgres.reply_time_available")))
        }
        Some("standby") => fields.extend([
            column(sample, "receiver_received_lsn", t!("view.replication.postgres.receiver_received_lsn_available")),
            column(sample, "written_lsn", t!("view.replication.postgres.written_lsn_available")),
            column(sample, "flushed_lsn", t!("view.replication.postgres.flushed_lsn_available")),
            column(sample, "replay_pause_state", t!("view.replication.postgres.replay_pause_state_available")),
            access(sample, "paused", t!("view.replication.postgres.replay_paused_access")),
            access(sample, "requested", t!("view.replication.postgres.replay_pause_requested_access")),
            access(sample, "state", t!("view.replication.postgres.replay_pause_state_access")),
        ]),
        Some("slot") => fields.extend([
            column(sample, "wal_status", t!("view.replication.postgres.wal_status_available")),
            column(sample, "safe_wal_size", t!("view.replication.postgres.safe_wal_size_available")),
            column(sample, "two_phase", t!("view.replication.postgres.two_phase_available")),
            column(sample, "two_phase_at", t!("view.replication.postgres.two_phase_at_available")),
            column(sample, "conflicting", t!("view.replication.postgres.conflicting_available")),
            column(sample, "inactive_since", t!("view.replication.postgres.inactive_since_available")),
            column(sample, "invalidation_reason", t!("view.replication.postgres.invalidation_reason_available")),
            column(sample, "failover", t!("view.replication.postgres.failover_available")),
            column(sample, "synced", t!("view.replication.postgres.synced_available")),
        ]),
        _ => {}
    }
    group(t!("view.replication.postgres.observation_context"), fields)
}

fn field(sample: &NativeSample, key: &str, label: String) -> ReplicationField {
    native(key, label, property(sample, key))
}

fn distance(sample: &NativeSample, key: &str, label: String) -> ReplicationField {
    match measurement(sample, key) {
        Some(value) => counter(key, label, Some(value)),
        None => native(key, label, property(sample, &format!("{key}_native"))),
    }
}

fn group(title: String, fields: Vec<ReplicationField>) -> ReplicationFieldGroup {
    ReplicationFieldGroup { title, fields }
}

fn column(sample: &NativeSample, key: &str, label: String) -> ReplicationField {
    native(
        &format!("column:{key}"),
        label,
        object_flag(sample, "column_availability", key).map(|available| {
            if available {
                t!("view.replication.postgres.supported")
            } else {
                t!("view.replication.postgres.unsupported")
            }
        }),
    )
}

fn access(sample: &NativeSample, key: &str, label: String) -> ReplicationField {
    native(
        &format!("access:{key}"),
        label,
        object_flag(sample, "replay_pause_access", key).map(|allowed| {
            if allowed { t!("view.replication.postgres.allowed") } else { t!("view.replication.postgres.denied") }
        }),
    )
}

fn object_flag(sample: &NativeSample, object: &str, field: &str) -> Option<bool> {
    serde_json::from_str::<serde_json::Value>(property(sample, object)?).ok()?.get(field)?.as_bool()
}

fn replay_is_paused(sample: &NativeSample) -> bool {
    property(sample, "replay_pause_state") == Some("paused")
        || (property(sample, "server_version_num")
            .and_then(|value| value.parse::<u32>().ok())
            .is_some_and(|version| (100_000..140_000).contains(&version))
            && property(sample, "replay_paused") == Some("true"))
}

pub fn slot_inspection_sql(name: &str) -> String {
    let quoted_name = name.replace('\'', "''");
    format!(
        "SELECT slot_name,slot_type,active,active_pid,restart_lsn,confirmed_flush_lsn \
        ,pg_catalog.to_jsonb(s)->>'wal_status' AS wal_status \
        ,pg_catalog.to_jsonb(s)->>'invalidation_reason' AS invalidation_reason \
        FROM pg_catalog.pg_replication_slots s WHERE slot_name='{quoted_name}';"
    )
}

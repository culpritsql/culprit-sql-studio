use crate::row::{NativeRow, Val, replace};

pub const LOCAL: &str = "91487244-730d-4b83-8e49-d482241c7288";

pub fn row() -> NativeRow {
    let base = crate::replication::reads::fixture::availability();
    let mut fields = base
        .columns()
        .filter(|(name, _)| {
            [
                "is_primary",
                "state",
                "native_state",
                "mode",
                "native_mode",
                "is_commit_participant",
                "database_state",
                "native_database_state",
                "is_suspended",
                "suspend_reason",
                "synchronization_health",
                "native_synchronization_health",
                "native_suspend_reason",
                "log_send_queue_kb",
                "redo_queue_kb",
                "log_send_rate_kb_per_second",
                "redo_rate_kb_per_second",
                "secondary_lag_seconds",
                "filestream_send_rate_kb_per_second",
                "low_water_mark_for_ghosts",
                "recovery_lsn",
                "truncation_lsn",
                "last_sent_lsn",
                "last_received_lsn",
                "last_hardened_lsn",
                "last_redone_lsn",
                "end_of_log_lsn",
                "last_commit_lsn",
                "last_sent_without_offset",
                "last_received_without_offset",
                "last_hardened_without_offset",
                "last_redone_without_offset",
                "last_commit_without_offset",
                "database_id",
                "group_id",
                "group_database_id",
                "replica_id",
                "is_local",
            ]
            .contains(name)
        })
        .map(|(name, value)| (name, value.clone()))
        .collect::<Vec<_>>();
    fields.extend([
        ("selected_database_id", Val::Int(7)),
        ("observer_replica_id", Val::Text(LOCAL.into())),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("state_present", Val::Int(1)),
    ]);
    replace(
        &NativeRow::of(&fields),
        &[
            ("replica_id", Val::Text(LOCAL.into())),
            ("database_id", Val::Int(7)),
            ("is_local", Val::Int(1)),
            ("group_id", Val::Null),
            ("group_database_id", Val::Null),
            ("mode", Val::Null),
            ("native_mode", Val::Null),
            ("redo_queue_kb", Val::Int(0)),
        ],
    )
}

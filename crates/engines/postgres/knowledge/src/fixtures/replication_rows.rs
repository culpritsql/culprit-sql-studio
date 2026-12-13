use culprit_protocol::text_query::Row;
use serde_json::Value;
pub fn native_row(source: &str, id: &str, values: Value) -> Row {
    Row::from_fields([
        ("native_source".into(), Some(source.into())),
        ("native_id".into(), Some(id.into())),
        ("native_values".into(), Some(values.to_string())),
    ])
}

pub fn slot() -> Value {
    serde_json::json!({
        "kind":"slot","name":"consumer","slot_name":"consumer","slot_type":"logical",
        "database_oid":"16384","database":"application","active":true,
        "active_pid":"42","backend_start":"2026-11-13T06:00:00.123456Z",
        "restart_lsn":"0/1234","confirmed_flush_lsn":"0/FFFF",
        "kept":"9007199254740993","safe_wal_size":"0",
        "server_version_num":"170000","read_database_oid":"16384","read_standby":false,
        "observed_at":"2026-11-13T06:00:01.123456Z","full_visibility":true
    })
}

pub fn sender() -> Value {
    serde_json::json!({
        "kind":"sender","name":"replica","active_pid":"42","backend_start":"2026-11-13T06:00:00.123456Z",
        "logical":true,"database":"application","database_oid":"16384","slot_name":"consumer",
        "state":"streaming","sync_state":"sync","sync_priority":"1",
        "current_lsn":"FFFFFFFF/FFFFFFFF","sent_lsn":"FFFFFFFF/FFFFFFFE",
        "write_lsn":"FFFFFFFF/FFFFFFFD","flush_lsn":"FFFFFFFF/FFFFFFFC","replay_lsn":"FFFFFFFF/FFFFFFFB",
        "write_lag":"00:00:00.123456","flush_lag":"00:00:01.123456","replay_lag":"00:00:02.123456",
        "write_lag_s":"0.123456","flush_lag_s":"1.123456","lag_s":"2.123456","behind":"4",
        "reply_time":"2026-11-13T06:00:00.654321Z","column_availability":{"reply_time":true},
        "server_version_num":"170000","read_database_oid":"16384","read_standby":false,
        "observed_at":"2026-11-13T06:00:01.123456Z","full_visibility":true
    })
}

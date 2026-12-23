//! The processor time of two resource pools and one scheduler monitor record, as the server answers them.
use crate::{
    resources::reads::processors::fixture::row,
    row::{NativeRow, Val},
};

fn extend(row: &NativeRow, fields: &[(&str, Val)]) -> NativeRow {
    NativeRow::of(
        &row.columns().map(|(key, value)| (key, value.clone())).chain(fields.iter().cloned()).collect::<Vec<_>>(),
    )
}

pub fn pool_row() -> NativeRow {
    extend(&row(),&[("pool_cpu_rows",Val::Text(r#"[{"pool_id":1,"statistics_started_without_offset":"2020-01-01T05:00:00.003","total_cpu_usage_ms":"9007199254740993"},{"pool_id":2,"statistics_started_without_offset":"2020-01-01T05:00:00.003","total_cpu_usage_ms":"0"}]"#.into()))])
}

pub fn history_row() -> NativeRow {
    history("Windows", 10, 50)
}

pub fn history(platform: &str, process: i32, idle: i32) -> NativeRow {
    let record = format!(
        r#"<Record id="7"><SchedulerMonitorEvent><SystemHealth><ProcessUtilization>{process}</ProcessUtilization><SystemIdle>{idle}</SystemIdle><Unrelated>private-payload</Unrelated></SystemHealth></SchedulerMonitorEvent></Record>"#
    );
    extend(
        &row(),
        &[
            ("record_ms_ticks", Val::Int(400)),
            ("host_platform", Val::Text(platform.into())),
            ("record_bytes", Val::Int(record.encode_utf16().count() as i64 * 2)),
            ("cpu_record", Val::Text(record)),
        ],
    )
}

pub mod closing_hour;
pub mod history;
pub mod recorded_hours;

use crate::query_store::fragment::QueryStoreFragment;
use crate::row::replace;
use crate::row::{NativeRow, Val};
use culprit_model::Result;
use culprit_model::runtime_measurement::StatementReferences;
use culprit_protocol::TelemetryStream;

pub fn record(row: &NativeRow, stream: TelemetryStream, references: StatementReferences) -> Result<QueryStoreFragment> {
    crate::query_store::fragment::decode(row, stream, references)
}

pub fn summary_row() -> NativeRow {
    NativeRow::of(&[
        ("replica_group_id", Val::Null),
        ("query_id", Val::Int(3)),
        ("context_settings_id", Val::Int(5)),
        ("object_id", Val::Int(0)),
        ("query_hash", Val::Text("0123456789ABCDEF".into())),
        ("query_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("plan_id", Val::Int(4)),
        ("definition_plan_id", Val::Int(4)),
        ("plan_hash", Val::Text("0011223344556677".into())),
        ("plan_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("executions", Val::Int(2)),
        ("known_executions", Val::Int(2)),
        ("aborted", Val::Int(0)),
        ("aborted_us", Val::Float(0.0)),
        ("failed", Val::Int(1)),
        ("log_bytes", Val::Null),
        ("log_complete", Val::Int(1)),
        ("duration_us", Val::Float(4000.0)),
        ("cpu_us", Val::Float(3000.0)),
        ("logical_reads", Val::Float(10.0)),
        ("physical_reads", Val::Float(0.0)),
        ("row_total", Val::Float(2.0)),
        ("tempdb_pages", Val::Null),
        ("page_server_read_availability", Val::Int(0)),
        ("avg_page_server_io_reads", Val::Null),
        ("last_page_server_io_reads", Val::Null),
        ("min_page_server_io_reads", Val::Null),
        ("max_page_server_io_reads", Val::Null),
        ("stdev_page_server_io_reads", Val::Null),
        ("page_server_native_fragments", Val::Int(2)),
        ("page_server_native_row", Val::Null),
        ("page_server_native_interval", Val::Null),
        ("page_server_native_outcome", Val::Null),
        ("sum_sq_us", Val::Float(10_000_000.0)),
        ("min_us", Val::Int(1000)),
        ("max_us", Val::Int(3000)),
        ("first_seen", Val::Text("2020-01-01T06:00:00.1533333Z".into())),
        ("last_seen", Val::Text("2020-01-01T06:00:01.3066667Z".into())),
        ("is_forced", Val::Int(0)),
    ])
}

pub fn runtime_row(duration: i64) -> NativeRow {
    crate::query_store::runtime_fields::fixture::with_nullable_columns(&NativeRow::of(&[
        ("plan_id", Val::Int(4)),
        ("replica_group_id", Val::Int(7)),
        ("execution_type", Val::Int(3)),
        ("count_executions", Val::Int(1)),
        ("avg_duration", Val::Float(duration as f64)),
        ("stdev_duration", Val::Float(0.0)),
        ("min_duration", Val::Int(duration)),
        ("max_duration", Val::Int(duration)),
        ("avg_cpu_time", Val::Float(1500.0)),
        ("avg_logical_io_reads", Val::Float(5.0)),
        ("avg_physical_io_reads", Val::Float(0.0)),
        ("avg_logical_io_writes", Val::Null),
        ("avg_rowcount", Val::Float(1.0)),
        ("avg_dop", Val::Float(1.0)),
        ("avg_query_max_used_memory", Val::Null),
        ("avg_clr_time", Val::Null),
        ("avg_log_bytes_used", Val::Null),
        ("avg_tempdb_space_used", Val::Null),
        ("page_server_read_availability", Val::Int(0)),
        ("avg_page_server_io_reads", Val::Null),
        ("last_page_server_io_reads", Val::Null),
        ("min_page_server_io_reads", Val::Null),
        ("max_page_server_io_reads", Val::Null),
        ("stdev_page_server_io_reads", Val::Null),
        ("first_execution_at", Val::Text("2020-01-01T06:00:00.1533333Z".into())),
        ("last_execution_at", Val::Text("2020-01-01T06:00:01.3066667Z".into())),
        ("is_forced", Val::Int(0)),
    ]))
}

pub fn definition_row(sql: &str) -> NativeRow {
    NativeRow::of(&[
        ("id", Val::Int(3)),
        ("family_variant_id", Val::Null),
        ("query_id", Val::Int(3)),
        ("context_settings_id", Val::Int(5)),
        ("object_id", Val::Int(0)),
        ("query_hash", Val::Text("0123456789ABCDEF".into())),
        ("query_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("source_bytes", Val::Int((sql.encode_utf16().count() * 2) as i64)),
        ("encrypted", Val::Bool(false)),
        ("restricted", Val::Bool(false)),
        ("payload", Val::Text(sql.into())),
    ])
}

pub fn compilation_row() -> NativeRow {
    NativeRow::of(&[
        ("query_id", Val::Int(3)),
        ("context_settings_id", Val::Int(5)),
        ("object_id", Val::Int(0)),
        ("query_hash", Val::Text("0123456789ABCDEF".into())),
        ("query_initial_compile_at", Val::Text("2020-01-01T06:00:00.1533333Z".into())),
        ("count_compiles", Val::Int(9_007_199_254_740_993)),
        ("avg_compile_duration", Val::Float(1500.5)),
        ("last_compile_duration", Val::Int(4300)),
        ("avg_bind_duration", Val::Float(250.5)),
        ("last_bind_duration", Val::Int(128)),
        ("avg_bind_cpu_time", Val::Float(125.5)),
        ("last_bind_cpu_time", Val::Int(64)),
        ("avg_optimize_duration", Val::Float(1000.25)),
        ("last_optimize_duration", Val::Int(2800)),
        ("avg_optimize_cpu_time", Val::Float(500.125)),
        ("last_optimize_cpu_time", Val::Int(900)),
        ("avg_compile_memory_kb", Val::Float(4096.5)),
        ("last_compile_memory_kb", Val::Int(8192)),
        ("max_compile_memory_kb", Val::Int(16384)),
        ("last_compile", Val::Text("2020-01-01T06:01:00Z".into())),
        ("compiling_s", Val::Int(60)),
    ])
}

pub fn variant_definition_row(sql: &str) -> NativeRow {
    let base = replace(&definition_row(sql), &[("family_variant_id", Val::Int(3))]);
    let mut fields = base.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("parent_query_id", Val::Int(1)),
        ("parent_context_settings_id", Val::Int(5)),
        ("parent_object_id", Val::Int(0)),
        ("parent_query_hash", Val::Text("0123456789ABCDEF".into())),
        ("parent_query_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("dispatcher_query_id", Val::Int(1)),
        ("dispatcher_definition_plan_id", Val::Int(2)),
        ("dispatcher_plan_hash", Val::Text("AABBCC0011223344".into())),
        ("dispatcher_plan_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
    ]);
    NativeRow::of(&fields)
}

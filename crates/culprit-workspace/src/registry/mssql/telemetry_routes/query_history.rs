//! Composed SQL Server Query Store history tests driven through the installed SQL Server binding.

use culprit_protocol::{CollectionBudget, CollectionSubject, TelemetryStream};
mod basic;
pub(super) mod boxed;
#[cfg(feature = "collector")]
mod closed_interval;
#[cfg(feature = "collector")]
pub(crate) mod closing_hour;
mod family;
mod page_server;
#[cfg(feature = "collector")]
pub(crate) mod recorded_hours;

use super::*;
use culprit_mssql::query_store::runtime_fields::{MetricFields, fields as runtime_metric_fields};

pub(super) fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::QueryHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T07:00:00Z".into(),
        },
        budget: CollectionBudget::default(),
    }
}

pub(super) fn extend(base: &NativeRow, extra: &[(&str, Val)]) -> NativeRow {
    let mut fields = base
        .columns()
        .filter(|(name, _)| !extra.iter().any(|(key, _)| key == name))
        .map(|(name, value)| (name.to_owned(), value.clone()))
        .collect::<Vec<_>>();
    fields.extend(extra.iter().map(|(name, value)| ((*name).to_owned(), value.clone())));
    let refs = fields.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>();
    NativeRow::of(&refs)
}

pub(super) fn pressure() -> NativeRow {
    NativeRow::of(&[
        ("sample_at", Val::Text("2020-01-01T06:01:59Z".into())),
        ("engine_edition", Val::Int(5)),
        ("database_edition", Val::Text("General Purpose".into())),
        ("replica_id", Val::Null),
        ("replica_role", Val::Int(0)),
        ("avg_cpu_percent", Val::Float(10.0)),
        ("avg_data_io_percent", Val::Float(10.0)),
        ("avg_log_write_percent", Val::Float(10.0)),
        ("avg_memory_usage_percent", Val::Null),
        ("max_worker_percent", Val::Float(10.0)),
        ("max_session_percent", Val::Float(30.0)),
        ("xtp_storage_percent", Val::Float(0.0)),
        ("avg_instance_cpu_percent", Val::Float(10.0)),
        ("avg_instance_memory_percent", Val::Float(40.0)),
        ("cpu_limit", Val::Float(10.0)),
        ("dtu_limit", Val::Null),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
    ])
}

pub(super) fn native_platform(edition: i64) -> NativeRow {
    scripted::metadata_of(edition)
}

pub(super) fn authority(edition: i64) -> NativeRow {
    replace(
        &database_context(edition),
        &[
            ("database_name", Val::Text("fixture".into())),
            ("catalog_database_name", Val::Text("fixture".into())),
            ("incarnation", if edition == 5 { Val::Text("logical".into()) } else { Val::Null }),
            ("physical_incarnation", if edition == 5 { Val::Text("physical".into()) } else { Val::Null }),
        ],
    )
}

pub(super) fn options(edition: i64, partitioned: bool) -> NativeRow {
    NativeRow::of(&[
        ("engine_edition", Val::Int(edition)),
        ("tempdb", Val::Int(1)),
        ("log_bytes", Val::Int(1)),
        ("replicas", Val::Int(i64::from(partitioned))),
        ("waits", Val::Int(1)),
        ("metadata_visibility", Val::Int(1)),
        ("actual_state_desc", Val::Text("READ_WRITE".into())),
        ("readonly_reason", Val::Int(0)),
        ("query_capture_mode_desc", Val::Text("AUTO".into())),
        ("variants", Val::Int(1)),
        ("page_server_read_availability", Val::Int(0)),
        ("wait_stats_capture_mode_desc", Val::Text("ON".into())),
    ])
}

pub(super) fn replica_row(id: i64, role: i64, name: Option<&str>) -> NativeRow {
    NativeRow::of(&[
        ("replica_group_id", Val::Int(id)),
        ("role_type", Val::Int(role)),
        ("replica_name", name.map_or(Val::Null, |name| Val::Text(name.into()))),
    ])
}

pub(super) fn description_rows() -> Replies {
    vec![
        Ok(vec![native_platform(5)]),
        Ok(vec![authority(5)]),
        Ok(vec![pressure()]),
        Ok(vec![options(5, true)]),
        Ok(vec![NativeRow::of(&[
            ("id", Val::Int(1)),
            ("starts", Val::Text("2020-01-01T06:00:00Z".into())),
            ("ends", Val::Text("2020-01-01T07:00:00Z".into())),
            ("has_older", Val::Int(1)),
            ("has_newer", Val::Int(1)),
        ])]),
        Ok(vec![replica_row(1, 1, None)]),
        Ok(vec![NativeRow::of(&[("plan_id", Val::Int(0))])]),
    ]
}

pub(super) fn closing_rows(availability: i64) -> Replies {
    let mut rows = description_rows();
    let Ok(options) = &mut rows[3] else { panic!() };
    options[0] = replace(&options[0], &[("page_server_read_availability", Val::Int(availability))]);
    let mut current = rows.drain(3..).collect::<Vec<_>>();
    current.push(Ok(vec![authority(5)]));
    current
}

/// A history without a single row: four streams, each behind its own look at the load.
pub(super) fn empty_replies() -> Replies {
    let mut replies = description_rows();
    replies.extend([
        Ok(vec![pressure()]),
        Ok(vec![]),
        Ok(vec![pressure()]),
        Ok(vec![]),
        Ok(vec![pressure()]),
        Ok(vec![pressure()]),
        Ok(vec![pressure()]),
    ]);
    replies.extend(closing_rows(0));
    replies
}

pub(super) fn runtime_row(duration: i64) -> NativeRow {
    let base = NativeRow::of(&[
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
    ]);
    let mut values = base.columns().map(|(name, value)| (name.to_owned(), value.clone())).collect::<Vec<_>>();
    for (field, _) in runtime_metric_fields().iter().flat_map(MetricFields::columns) {
        if !values.iter().any(|(name, _)| name == &field) {
            values.push((field, Val::Null));
        }
    }
    let refs = values.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>();
    NativeRow::of(&refs)
}

pub(super) fn summary_identity_fields() -> Vec<(&'static str, Val)> {
    vec![
        ("query_id", Val::Int(3)),
        ("context_settings_id", Val::Int(5)),
        ("object_id", Val::Int(0)),
        ("query_hash", Val::Text("0123456789ABCDEF".into())),
        ("query_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("definition_plan_id", Val::Int(4)),
        ("plan_hash", Val::Text("0011223344556677".into())),
        ("plan_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
    ]
}

pub(super) fn identified_runtime(group: i64, duration: i64) -> NativeRow {
    let mut extra = summary_identity_fields();
    extra.push(("replica_group_id", Val::Int(group)));
    extend(&runtime_row(duration), &extra)
}

pub(super) fn identified_wait(group: i64, total: i64) -> NativeRow {
    extend(
        &identified_runtime(group, 1_000),
        &[
            ("wait_category", Val::Int(3)),
            ("total_query_wait_time_ms", Val::Int(total)),
            ("avg_query_wait_time_ms", Val::Float(total as f64)),
            ("min_query_wait_time_ms", Val::Int(total)),
            ("max_query_wait_time_ms", Val::Int(total)),
            ("last_query_wait_time_ms", Val::Null),
            ("stdev_query_wait_time_ms", Val::Null),
            ("wait_category_desc", Val::Null),
            ("execution_type_desc", Val::Null),
        ],
    )
}

pub(super) fn definition_row(sql: &str) -> NativeRow {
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

pub(super) fn variant_definition_row(sql: &str) -> NativeRow {
    extend(
        &definition_row(sql),
        &[
            ("family_variant_id", Val::Int(3)),
            ("parent_query_id", Val::Int(1)),
            ("parent_context_settings_id", Val::Int(5)),
            ("parent_object_id", Val::Int(0)),
            ("parent_query_hash", Val::Text("0123456789ABCDEF".into())),
            ("parent_query_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
            ("dispatcher_query_id", Val::Int(1)),
            ("dispatcher_definition_plan_id", Val::Int(2)),
            ("dispatcher_plan_hash", Val::Text("AABBCC0011223344".into())),
            ("dispatcher_plan_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ],
    )
}

pub(super) fn lengths(row: &NativeRow) -> NativeRow {
    let fields = row
        .columns()
        .filter(|(name, _)| matches!(*name, "id" | "source_bytes"))
        .map(|(name, value)| (name.to_owned(), value.clone()))
        .collect::<Vec<_>>();
    let refs = fields.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>();
    NativeRow::of(&refs)
}

pub(super) async fn drain_history(source: &mut TelemetrySource) -> Vec<TelemetryRecord> {
    let mut all = Vec::new();
    for stream in [
        TelemetryStream::QueryRuntime,
        TelemetryStream::QueryWaits,
        TelemetryStream::QueryDefinitions,
        TelemetryStream::PlanDefinitions,
    ] {
        all.extend(drain_stream(source, stream).await);
    }
    all
}

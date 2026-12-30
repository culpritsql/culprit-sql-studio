use crate::resources::pool::fixture::identity_row;
use crate::row::{NativeRow, Val, replace};

pub fn row(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("sample_at", Val::Text(at.into())),
        ("avg_cpu_percent", Val::Float(0.0)),
        ("avg_data_io_percent", Val::Null),
        ("avg_log_write_percent", Val::Float(70.0)),
        ("max_worker_percent", Val::Float(35.0)),
        ("max_session_percent", Val::Float(40.0)),
        ("avg_instance_memory_percent", Val::Float(65.0)),
        ("avg_instance_cpu_percent", Val::Float(80.0)),
        ("avg_edtu_percent", Val::Float(0.0)),
        ("instance_vcores", Val::Float(8.0)),
        ("used_storage_mb", Val::Int(512)),
        ("allocated_storage_mb", Val::Int(768)),
        ("storage_limit_mb", Val::Int(1024)),
        ("used_storage_percent", Val::Float(50.0)),
        ("allocated_storage_percent", Val::Float(75.0)),
    ])
}

/// The current-settings fixture uses native-shaped original GUIDs; older resource-history cases stay unchanged.
pub fn settings_member(at: &str) -> NativeRow {
    crate::row::replace(
        &identity_row(),
        &[
            ("incarnation", Val::Text("11111111-1111-1111-1111-111111111111".into())),
            ("physical_incarnation", Val::Text("22222222-2222-2222-2222-222222222222".into())),
            ("observed_at", Val::Text(at.into())),
        ],
    )
}

/// The load of a quiet pool, at one point.
pub fn pressure(at: &str) -> NativeRow {
    let quiet = ["avg_cpu_percent", "avg_instance_cpu_percent", "avg_data_io_percent", "avg_log_write_percent"];
    let load = replace(&row(at), &quiet.map(|name| (name, Val::Float(10.0))));
    let at = [("observed_at", Val::Text(at.into()))];
    NativeRow::new(load.columns().map(|(name, value)| (name, value.clone())).chain(at))
}

/// The same with what a read of the pool's present state asks about its member.
pub fn current_member(at: &str) -> NativeRow {
    let row = settings_member(at);
    let extra = [
        ("selected_database_id", Val::Int(7)),
        ("database_id", Val::Int(7)),
        ("pool_engine_edition", Val::Int(5)),
        ("native_tier", Val::Text("General Purpose".into())),
        ("server_performance_state", Val::Int(1)),
        ("metadata_visibility", Val::Int(1)),
    ];
    NativeRow::new(row.columns().map(|(name, value)| (name, value.clone())).chain(extra))
}

pub fn settings_point(at: &str) -> NativeRow {
    let extra = [
        ("selected_database_id", Val::Int(7)),
        ("database_id", Val::Int(7)),
        ("min_cpu", Val::Int(0)),
        ("max_cpu", Val::Int(80)),
        ("cap_cpu", Val::Int(100)),
        ("min_memory", Val::Null),
        ("max_memory", Val::Int(75)),
        ("pool_max_io", Val::Int(2048)),
    ];
    let row = settings_member(at);
    NativeRow::of(
        &row.columns()
            .chain(extra.iter().map(|(name, value)| (*name, value)))
            .map(|(name, value)| (name, value.clone()))
            .collect::<Vec<_>>(),
    )
}

pub fn settings_layout() -> Vec<NativeRow> {
    crate::resources::pool::settings::MSSQL_POOL_SETTING_NAMES
        .into_iter()
        .map(|name| {
            NativeRow::of(&[
                ("name", Val::Text(name.into())),
                ("system_type_id", Val::Int(if matches!(name, "min_cpu" | "max_cpu" | "cap_cpu") { 48 } else { 56 })),
            ])
        })
        .collect()
}

/// What SQL Server says about the start of the process that serves the pool, if the login may see it.
pub fn process_start(visible: bool) -> NativeRow {
    let start = crate::activity::reads::held::database_context::fixture::epoch_fields(visible);
    NativeRow::new(start.into_iter().chain([("replica_id", Val::Null)]))
}

/// The only database of the pool, which is the one of [`current_member`].
pub fn members() -> Vec<NativeRow> {
    vec![NativeRow::of(&[
        ("database_id", Val::Int(7)),
        ("database_name", Val::Text("fixture-db".into())),
        ("server_name", Val::Text("fixture-server".into())),
        ("logical_database_guid", Val::Text("11111111-1111-1111-1111-111111111111".into())),
        ("physical_database_guid", Val::Text("22222222-2222-2222-2222-222222222222".into())),
        ("primary_group_id", Val::Int(3)),
    ])]
}

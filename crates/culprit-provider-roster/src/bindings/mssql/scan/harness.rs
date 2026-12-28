//! Shared SQL-routed `MssqlBinding` scan harness for Workspace scan tests.
use super::super::MssqlBinding;
use culprit_core::{PopulationAcquisition, PopulationSnapshots, SnapshotAcquisition, SnapshotDraft};
use culprit_model::{error::ErrorCode, snapshot_options::SnapshotOptions};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::native_test_support::scripted::{self, ReadTrace, ScanHandler, ScriptError, StreamScript};
use culprit_portable_roster::engine_ids;
use culprit_protocol::SourceShutdown;
use culprit_read::ReadBatch;
use std::sync::Arc;

pub(super) type ScanReply = (std::result::Result<Vec<NativeRow>, ScriptError>, Option<SourceShutdown>);

pub(super) fn denied() -> std::result::Result<Vec<NativeRow>, ScriptError> {
    Err(scripted::refusal(ErrorCode::PermissionDenied, 300))
}

pub(super) fn probe_row(edition: i64, database: &str) -> NativeRow {
    let edition_name = match edition {
        5 => "SQL Azure",
        8 => "SQL Managed Instance",
        _ => "Standard Edition (64-bit)",
    };
    let (version, major, banner) = if edition == 5 {
        ("12.0.2000.8", "12", "Microsoft SQL Azure (RTM) - 12.0.2000.8")
    } else {
        ("16.0.4135.4", "16", "Microsoft SQL Server 2022")
    };
    NativeRow::of(&[
        ("version", Val::Text(version.into())),
        ("major", Val::Text(major.into())),
        ("edition", Val::Text(edition_name.into())),
        ("engine_edition", Val::Int(edition)),
        ("version_banner", Val::Text(banner.into())),
        ("database_edition", if edition == 5 { Val::Text("General Purpose".into()) } else { Val::Null }),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("database_name", Val::Text(database.into())),
        ("data_bytes", Val::Null),
        ("can_view_database_state", Val::Int(0)),
        ("can_view_server_state", Val::Int(0)),
        ("can_showplan", Val::Int(1)),
        ("can_view_definition", Val::Int(1)),
        ("login_name", Val::Text("admin".into())),
        ("user_name", Val::Text("dbo".into())),
        ("rds", Val::Int(0)),
    ])
}

pub(super) fn route_probe(sql: &str, edition: i64, database: &str) -> Option<ScanReply> {
    if sql.contains("AS version_banner") && sql.contains("AS can_showplan") {
        return Some((Ok(vec![probe_row(edition, database)]), None));
    }
    if sql.contains("sqlserver_start_time), 126) + 'Z' AS started_at") {
        return Some((Ok(vec![]), None));
    }
    None
}

pub(super) fn extend(row: &NativeRow, extra: &[(&str, Val)]) -> NativeRow {
    let mut columns = row.columns().map(|(key, value)| (key, value.clone())).collect::<Vec<_>>();
    columns.extend(extra.iter().map(|(key, value)| (*key, value.clone())));
    NativeRow::of(&columns)
}

pub(super) fn scan_options() -> SnapshotOptions {
    SnapshotOptions { plans: 0, top_queries: 1, ..Default::default() }
}

pub(super) fn binding(host: &str, handler: ScanHandler) -> MssqlBinding {
    MssqlBinding::bind(scripted::scan_provider(host, 1433, handler).unwrap())
}

pub(super) fn streaming_provider(
    host: &str,
    port: u16,
    generation: Option<u64>,
    replies: Vec<std::result::Result<Vec<NativeRow>, ScriptError>>,
    batches: Vec<std::result::Result<ReadBatch<NativeRow>, ScriptError>>,
) -> (culprit_mssql_host::native::MssqlProvider, Arc<ReadTrace>) {
    StreamScript { replies, batches, generation, ..Default::default() }.provider(host, port).unwrap()
}

pub(super) fn compose(acquisition: SnapshotAcquisition) -> SnapshotDraft {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    acquisition.compose(owner, &roster).unwrap()
}

pub(super) fn compose_populations(
    acquisition: PopulationAcquisition,
    options: &SnapshotOptions,
) -> PopulationSnapshots {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    acquisition.compose(owner, &roster, options).unwrap()
}

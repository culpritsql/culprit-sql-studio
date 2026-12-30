use crate::instance::fixture::{epoch, metadata};
use crate::reads::{Answers, WITHOUT_RIGHT};
use crate::resources::reads::history::fixture::instance_pressure_row;
use crate::row::{NativeRow, Val, integer, replace};
use crate::session::ReadResult;

pub const MSSQL_AGENT_HISTORY_SOURCE: &str = crate::sources::AGENT_HISTORY.name;

/// Azure SQL Database has no jobs, so the read only proves which database it asked.
pub fn azure() -> Vec<ReadResult<Vec<NativeRow>>> {
    let platform = crate::instance::fixture::azure_metadata();
    let logical = crate::backup_history::fixture::azure_authority();
    vec![Ok(vec![platform.clone()]), Ok(vec![logical.clone()]), Ok(vec![logical]), Ok(vec![platform])]
}

pub fn replies() -> Vec<ReadResult<Vec<NativeRow>>> {
    vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![instance_pressure_row()]),
        Ok(layout_rows()),
        Ok(vec![instance_pressure_row()]),
        Ok(vec![context_row()]),
        Ok(vec![job_row()]),
        Ok(vec![step_row()]),
        Ok(vec![history_row()]),
        Ok(layout_rows()),
        Ok(vec![context_row()]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
    ]
}

pub fn layout_rows() -> Vec<NativeRow> {
    let groups: &[&[(&str, i64)]] = &[
        &[
            ("job_id", 36),
            ("name", 231),
            ("enabled", 48),
            ("start_step_id", 56),
            ("version_number", 56),
            ("date_created", 61),
            ("date_modified", 61),
        ],
        &[("job_id", 36), ("step_id", 56), ("step_name", 231), ("subsystem", 231), ("database_name", 231)],
        &[
            ("instance_id", 56),
            ("job_id", 36),
            ("step_id", 56),
            ("step_name", 231),
            ("run_status", 56),
            ("run_date", 56),
            ("run_time", 56),
            ("run_duration", 56),
            ("sql_message_id", 56),
            ("sql_severity", 56),
            ("retries_attempted", 56),
            ("server", 231),
        ],
        &[
            ("session_id", 56),
            ("job_id", 36),
            ("run_requested_date", 61),
            ("run_requested_source", 231),
            ("queued_date", 61),
            ("start_execution_date", 61),
            ("stop_execution_date", 61),
            ("last_executed_step_id", 56),
            ("last_executed_step_date", 61),
            ("next_scheduled_run_date", 61),
        ],
        &[("session_id", 56), ("agent_start_date", 61)],
        &[("servicename", 231), ("status", 56), ("last_startup_time", 43)],
    ];
    groups
        .iter()
        .enumerate()
        .flat_map(|(kind, fields)| {
            fields.iter().map(move |(column, native_type)| {
                NativeRow::of(&[
                    ("kind", Val::Int(kind as i64)),
                    ("column_name", Val::Text((*column).into())),
                    ("object_id", Val::Int(100 + kind as i64)),
                    ("is_sysadmin", Val::Int(1)),
                    ("msdb_access", Val::Int(1)),
                    ("object_select", Val::Int(1)),
                    ("service_visibility", Val::Int(1)),
                    ("native_type", Val::Int(*native_type)),
                    ("native_length", Val::Int(256)),
                    ("native_nullable", Val::Int(1)),
                ])
            })
        })
        .collect()
}

/// What a login gets that may read the five tables without being an administrator, and what it gets without one of them.
/// The other one may read only what the jobs and their steps are, so nothing says when they ran or whether they failed.
pub fn recorded() -> Vec<Answers> {
    const HISTORY: usize = 2;
    const ACTIVITY: usize = 3;
    vec![of_login_without(&[]), of_login_without(&[HISTORY, ACTIVITY])]
}

fn of_login_without(tables: &[usize]) -> Answers {
    const LAYOUT: &str = "HAS_PERMS_BY_NAME(wanted.object_name";
    const WITHOUT: [&[&str]; 5] = [
        &[WITHOUT_RIGHT, "SELECT ON msdb.dbo.sysjobs", LAYOUT],
        &[WITHOUT_RIGHT, "SELECT ON msdb.dbo.sysjobsteps", LAYOUT],
        &[WITHOUT_RIGHT, "SELECT ON msdb.dbo.sysjobhistory", LAYOUT],
        &[WITHOUT_RIGHT, "SELECT ON msdb.dbo.sysjobactivity", LAYOUT],
        &[WITHOUT_RIGHT, "SELECT ON msdb.dbo.syssessions", LAYOUT],
    ];
    let layout = |hidden: Option<usize>| -> Vec<_> {
        let row = |row: &NativeRow| {
            let kind = integer(row, "kind").unwrap();
            let shown = !tables.iter().chain(&hidden).any(|hidden| *hidden as i64 == kind);
            replace(row, &[("is_sysadmin", Val::Int(0)), ("object_select", Val::Int(shown.into()))])
        };
        layout_rows().iter().map(row).collect()
    };
    let active =
        [("activity_session_id", Val::Int(7)), ("started_without_offset", Val::Text("2020-01-01T07:59:30.000".into()))];
    let no_session = [("session_id", Val::Null), ("agent_started_without_offset", Val::Null)];
    let no_service = [("servicename", Val::Null), ("service_status", Val::Null), ("started_with_offset", Val::Null)];
    let mut answers: Answers = vec![
        (&[LAYOUT], layout(None)),
        (&["LEFT JOIN msdb.dbo.sysjobactivity"], vec![replace(&job_row(), &active)]),
        (&["FROM msdb.dbo.sysjobs j"], vec![job_row()]),
        (&["FROM msdb.dbo.sysjobsteps"], vec![step_row()]),
        (&["FROM msdb.dbo.sysjobhistory"], vec![history_row()]),
        (&["CAST(NULL AS int) AS session_id"], vec![replace(&context_row(), &no_session)]),
        (&["CAST(NULL AS nvarchar(256)) AS servicename"], vec![replace(&context_row(), &no_service)]),
        (&["AS agent_started_without_offset"], vec![context_row()]),
    ];
    answers.extend(WITHOUT.into_iter().enumerate().map(|(kind, parts)| (parts, layout(Some(kind)))));
    answers
}

pub const AT: &str = "2020-01-01T06:00:00Z";

pub const JOB: &str = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb";

pub fn context_row() -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text(AT.into())),
        ("session_id", Val::Int(7)),
        ("agent_started_without_offset", Val::Text("2020-01-01T07:59:00.000".into())),
        ("servicename", Val::Text("SQL Server Agent (MSSQLSERVER)".into())),
        ("service_status", Val::Int(4)),
        ("started_with_offset", Val::Text("2020-01-01T07:59:00.000+02:00".into())),
    ])
}

pub fn job_row() -> NativeRow {
    let mut fields = vec![
        ("observed_at", Val::Text(AT.into())),
        ("job_id", Val::Text(JOB.into())),
        ("name", Val::Text("current job".into())),
        ("enabled", Val::Int(1)),
        ("start_step_id", Val::Int(1)),
        ("version_number", Val::Int(2)),
        ("all_rows", Val::Int(1)),
    ];
    for field in [
        "created_without_offset",
        "modified_without_offset",
        "activity_session_id",
        "requested_without_offset",
        "request_source",
        "queued_without_offset",
        "started_without_offset",
        "stopped_without_offset",
        "last_executed_step_id",
        "last_step_without_offset",
        "next_scheduled_without_offset",
    ] {
        fields.push((field, Val::Null));
    }
    NativeRow::of(&fields)
}

pub fn step_row() -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text(AT.into())),
        ("job_id", Val::Text(JOB.into())),
        ("step_id", Val::Int(1)),
        ("step_name", Val::Text("current step".into())),
        ("subsystem", Val::Text("TSQL".into())),
        ("database_name", Val::Text(String::new())),
        ("all_rows", Val::Int(1)),
    ])
}

pub fn history_row() -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text(AT.into())),
        ("job_id", Val::Text(JOB.into())),
        ("instance_id", Val::Int(2147483647)),
        ("record_before", Val::Null),
        ("all_rows", Val::Int(1)),
        ("step_id", Val::Int(1)),
        ("step_name", Val::Text("stored step".into())),
        ("run_status", Val::Int(0)),
        ("run_date", Val::Int(20200101)),
        ("run_time", Val::Int(0)),
        ("run_duration", Val::Int(250101)),
        ("sql_message_id", Val::Int(0)),
        ("sql_severity", Val::Int(0)),
        ("retries_attempted", Val::Int(0)),
        ("server", Val::Text(String::new())),
    ])
}

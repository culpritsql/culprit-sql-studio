use crate::instance::fixture::{epoch, metadata};
use crate::reads::Answers;
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;

pub fn ag(at: &str) -> NativeRow {
    let original = crate::replication::reads::fixture::availability();
    let original = replace(&original, &[("database_id", Val::Int(7)), ("is_local", Val::Int(1))]);
    let mut fields = original.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.push(("recovery_observed_at", Val::Text(at.into())));
    NativeRow::of(&fields)
}

pub fn selected(at: &str) -> NativeRow {
    replace(
        &crate::activity::reads::held::current_request_work_fixture::point(at),
        &["updateability", "work_updateability"].map(|role| (role, Val::Text("READ_ONLY".into()))),
    )
}

pub fn redo_row(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text(at.into())),
        ("selected_database_id", Val::Int(7)),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("redo_session_id", Val::Int(19)),
        ("redo_request_id", Val::Int(0)),
        ("redo_generation", Val::Text("2020-01-01T04:00:00.0030000".into())),
        ("redo_started", Val::Text("2020-01-01T05:58:00.0030000".into())),
        ("redo_command", Val::Text("DB STARTUP".into())),
        ("redo_wait_type", Val::Text("LCK_M_SCH_M".into())),
        ("redo_wait_ms", Val::Int(3)),
        ("redo_wait_resource", Val::Text("OBJECT: 7:42000:0".into())),
        ("redo_blocker", Val::Int(42)),
        ("reader_session_id", Val::Int(42)),
        ("reader_generation", Val::Text("2020-01-01T04:00:00.0030000".into())),
    ])
}

/// A poll of the secondary that finds the request which reads there, and what the redo waits for. Only a primary can be
/// written to, so the database says here itself what it is. After the poll of a whole server, the answer about the work of
/// the request says it, so that one is here too.
pub fn recordings() -> Vec<Answers> {
    use crate::activity::reads::held::current_request_work_fixture::{self, running};
    const AT: &str = "2020-01-01T06:00:00Z";
    let role = ("updateability", Val::Text("READ_ONLY".into()));
    let plan = replace(&current_request_work_fixture::cache(AT, 4), std::slice::from_ref(&role));
    let database = replace(&crate::backup_history::fixture::local(3, AT), &[role]);
    let mut answers = running("READ_ONLY");
    answers.extend([
        (&["AS catalog_database_id,sd.name AS catalog_database_name"] as &[_], vec![database]),
        (&["hadr_enabled"], vec![crate::replication::reads::fixture::layout(Val::Int(1), 1)]),
        (&["recovery_observed_at"], vec![ag(AT)]),
        (&["redo_session_id"], vec![redo_row(AT)]),
        (&["@targets xml"], vec![selected(AT)]),
        (&["sys.dm_exec_text_query_plan"], vec![current_request_work_fixture::text_only(&plan)]),
        (&["sys.dm_exec_query_stats"], current_request_work_fixture::runs_in(&plan)),
    ]);
    // The server has groups, and this database is in none of them. Somebody set it to read-only.
    let mut no_secondary = answers.clone();
    let about_the_replica =
        |asks: &[&str]| ["recovery_observed_at", "redo_session_id"].iter().any(|one| asks.contains(one));
    no_secondary.retain(|(asks, _)| !about_the_replica(asks));
    no_secondary.push((&["recovery_observed_at"], vec![]));
    no_secondary.push((&["is_in_standby"], vec![NativeRow::of(&[("is_in_standby", Val::Bool(false))])]));
    vec![answers, no_secondary]
}

pub fn replies() -> Vec<ReadResult<Vec<NativeRow>>> {
    let layout = || crate::replication::reads::fixture::layout(Val::Int(1), 1);
    vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![crate::activity::reads::held::current_request_work_fixture::authority(
            "2020-01-01T06:00:00Z",
            Some("READ_ONLY"),
        )]),
        Ok(vec![selected("2020-01-01T06:00:00.1Z")]),
        Ok(vec![layout()]),
        Ok(vec![ag("2020-01-01T06:00:00.2Z")]),
        Ok(vec![redo_row("2020-01-01T06:00:00.3Z")]),
        Ok(vec![layout()]),
        Ok(vec![ag("2020-01-01T06:00:00.4Z")]),
        Ok(vec![redo_row("2020-01-01T06:00:00.5Z")]),
        Ok(vec![selected("2020-01-01T06:00:00.6Z")]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![crate::activity::reads::held::current_request_work_fixture::authority(
            "2020-01-01T06:00:01Z",
            Some("READ_ONLY"),
        )]),
    ]
}

//! Which operator of its plan a running statement is at, from the poll that finds it to what a person reads.

use super::investigation_case::{
    Case, GENERAL, GENERAL_ANSWER, NEIGHBOR, Told, after_the_counters_of_requests, columns, running,
};
use super::scripted_server::{AZURE, ENTERPRISE, Owner, Reply, Script, Server, Wait, text, with};
use chrono::{DateTime, Utc};
use culprit_mssql::activity::reads::held::{
    current_execution_profile_fixture as profile, current_request_work_fixture::without_finished_run,
    fixture::census_row,
};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql::sql_parameter::SqlParameter;

const SLOW: i64 = 42;
const PROFILE: &str = "mssql.current-execution-profile";
const LONG_RUNNING: &str = "Long-running request";
const NO_AVERAGE: &str = "SQL Server hasn’t recorded a finished run of this plan yet.";

/// Azure SQL Database never says whether a statement is one of its own.
const ON_AZURE: [(&str, Val); 1] = [("cloud_internal", Val::Null)];

/// The plan that the request names, after some finished runs, with what the server says about its text.
fn plan(origin: &[(&str, Val)]) -> NativeRow {
    let hash = format!("{SLOW:016X}");
    let xml = profile::XML.replace("0123456789ABCDEF", &hash);
    let request = census_row(SLOW, Some(0), "Running");
    let handle = request.columns().find(|(name, _)| *name == "sql_handle").unwrap().1;
    let Val::Text(handle) = handle else { panic!("{handle:?}") };
    let own = [
        ("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)),
        ("plan", text(xml)),
        ("query_hash", text(format!("0x{hash}"))),
        ("sql_handle", text(format!("0x{handle}"))),
    ];
    with(&with(&profile::cache("", 4), &own), origin)
}

fn progress(server: &Server, parameters: &[SqlParameter], now: DateTime<Utc>) -> Vec<Reply> {
    let (session, point) = running(server, parameters, now);
    let request = server.found(session, now).unwrap();
    let workers = || [1, 2].map(|task| with(&profile::task("", task), &columns(&request))).to_vec();
    let guard = with(&profile::guard(), &columns(&point));
    let plan = &server.plans[&session];
    vec![
        Ok(vec![point.clone()]),
        Ok(workers()),
        Ok(vec![profile::layout(true, true)]),
        Ok(vec![plan.clone()]),
        Ok(vec![profile::profile(1, 1), profile::profile(2, 4_200_000), guard]),
        Ok(workers()),
        Ok(vec![plan.clone()]),
        Ok(vec![point]),
    ]
}

/// The request gets its live numbers while it runs, and they stay with the incident when it has ended.
fn case(edition: i64, plan: NativeRow, says: Vec<&'static str>) -> Case {
    let trigger = Wait {
        session: SLOW,
        kind: "SOS_SCHEDULER_YIELD",
        page: "",
        ms: 65_000,
        has_statement: true,
        owner: Owner::Nobody,
    };
    let asks = |before: &str, sql: &str| sql.contains("work_elapsed_ms") && after_the_counters_of_requests(before);
    let numbers = ["2 operator-thread rows across 1 native operator", "Table Scan operator on dbo.items", "4200000"];
    Case {
        edition,
        trigger,
        ends_after: Some(2),
        scripts: vec![Script { recipe: PROFILE, asks, answers: progress }],
        plan: Some(plan),
        lacks: None,
        names_right: None,
        stops_after: None,
        asked: vec![GENERAL, GENERAL, PROFILE],
        statements: if edition == AZURE { 24 } else { 33 },
        told: vec![
            Told {
                title: LONG_RUNNING,
                session: SLOW,
                says: numbers.into_iter().chain(says.clone()).collect(),
                said: [GENERAL_ANSWER].into_iter().chain(says).collect(),
            },
            Told { title: LONG_RUNNING, session: NEIGHBOR, says: vec![GENERAL_ANSWER], said: vec![] },
        ],
    }
}

/// The usual incident is a new query whose bad plan has never got to its end.
#[tokio::test(start_paused = true)]
async fn a_query_that_never_finished_shows_which_operator_of_its_plan_is_running() {
    case(AZURE, without_finished_run(&plan(&ON_AZURE)), vec![NO_AVERAGE]).holds().await;
}

/// A question that doesn't fit a statement of unknown origin costs neither the general answer nor the live numbers.
#[tokio::test(start_paused = true)]
async fn a_plan_that_azure_does_not_place_still_shows_which_operator_is_running() {
    case(AZURE, plan(&ON_AZURE), vec![]).holds().await;
}

/// SQL Server names a database only for the text of a module, so nobody can say whose statement this is either.
#[tokio::test(start_paused = true)]
async fn a_statement_outside_a_procedure_still_shows_which_operator_is_running() {
    case(ENTERPRISE, plan(&[("engine_internal", Val::Null)]), vec![]).holds().await;
}

/// Of a longer text only the beginning is read, and Culprit's own mark could be behind it.
#[tokio::test(start_paused = true)]
async fn a_procedure_of_more_than_2048_characters_still_shows_which_operator_is_running() {
    let long = [("text_complete", Val::Bool(false)), ("source_text_bytes", Val::Int(9_000))];
    case(ENTERPRISE, plan(&long), vec![]).holds().await;
}

//! The roster of a server whose sessions are described by the rows of the second statement.
//!
//! These rows carry a few columns more than SQL Server returns, for what only the roster knows: `scope_basis` and
//! `no_current_request`, the oldest transaction, the connection of an idle session, and whether the session is one of
//! [`OF_THE_SERVER`].
use super::{AT, DATABASE, MOST_ENTRIES, REQUESTS, Roster, SESSIONS, SessionNumber};
use crate::activity::reads::{query_memory, session_context::RESERVED_PAGES};
use crate::reads::Answers;
use crate::row::{NativeRow, Val, optional_counter, optional_signed_integer, optional_text};
use crate::session::ReadResult;

/// The database that the rows of the fixtures are about, and another one.
const OWN_DATABASE: i64 = 7;
const ELSEWHERE: i64 = 9;

/// The workload group of a request, in the rows of the later reading too.
pub const REQUEST_GROUP: &str = "request_group_id";

/// SQL Server's own sessions have this column. The first statement lists their requests, but not them.
pub const OF_THE_SERVER: &str = "session_of_the_server";

/// The part of a poll's last statement that picks the sessions of the roster. Its rows say what the poll was about.
pub const SHOWS_THEM: &str = "WHERE SUBSTRING(@P3,s.session_id,1)='1'";

/// Whether this is the first statement of a poll.
pub fn asks_who_is_there(sql: &str) -> bool {
    sql.starts_with(&format!("DECLARE /* culprit */ @{AT}"))
}

/// The answer to the first statement of a poll, if `next` is the answer to the second one. A test whose two statements
/// see different moments gives a roster of its own, and that one isn't answered here. A poll that has no answer left for
/// its question about query memory learns that nobody has any.
pub fn answer(sql: &str, next: Option<&ReadResult<Vec<NativeRow>>>) -> Option<Vec<NativeRow>> {
    if next.is_none() {
        return query_memory::fixture::nobody(sql);
    }
    let rows = next.filter(|_| asks_who_is_there(sql))?.as_ref().ok()?;
    (!is_roster(rows)).then(|| vec![of(rows)])
}

fn is_roster(rows: &[NativeRow]) -> bool {
    rows.first().is_some_and(|row| row.get(SESSIONS).is_some())
}

/// What the three statements of a poll get, if these rows are its sessions and nobody has memory for a query.
pub fn poll(rows: Vec<NativeRow>) -> Answers {
    vec![
        (&["DECLARE /* culprit */ @native_observed_at"], vec![of(&rows)]),
        (&["AS memory_grants"], vec![query_memory::fixture::answer("")]),
        (&[SHOWS_THEM], rows),
    ]
}

/// The same roster for a login that may not read the views about transactions.
pub fn without_transactions(roster: &NativeRow) -> NativeRow {
    let lists = ["session_transactions", "begun_transactions", "database_transactions"].map(|list| (list, Val::Null));
    crate::row::replace(&crate::row::replace(roster, &lists), &[("refused_transactions", Val::Int(300))])
}

/// The same roster after its list of requests has reached the limit.
pub fn cut_off(roster: &NativeRow) -> NativeRow {
    let known = optional_text(roster, REQUESTS).unwrap().unwrap_or_default();
    let request = |id| format!("{},{id},{OWN_DATABASE},0,,0,0,2020-01-01T07:58:00,running,0,;", SessionNumber::MAX);
    let requests = (0..=MOST_ENTRIES).map(request).fold(known, |list, entry| list + &entry);
    crate::row::replace(roster, &[(REQUESTS, Val::Text(requests))])
}

/// At which position a poll of the login's own database shows this session. The poll decides the order itself.
pub fn position(rows: &[NativeRow], session: &str) -> usize {
    let roster = Roster::read(&of(rows), true).unwrap();
    let shown = roster.choose(rows.len()).rows(rows).unwrap();
    let number = |row| optional_counter(row, "session_id").unwrap();
    shown.iter().position(|(row, _)| number(row).as_deref() == Some(session)).expect("the poll shows this session")
}

/// A roster that a recording already has stays as it is.
pub fn of(rows: &[NativeRow]) -> NativeRow {
    if is_roster(rows) {
        return rows[0].clone();
    }
    let number = |row: &NativeRow, name| optional_signed_integer(row, name).ok().flatten();
    let words = |row: &NativeRow, name| optional_text(row, name).ok().flatten();
    let (mut sessions, mut requests) = (Vec::<((i64, String), String)>::new(), String::new());
    let (mut of_sessions, mut begun, mut in_databases) = (String::new(), String::new(), String::new());
    let (mut connections, mut scope, mut visibility) = (String::new(), Val::Null, Val::Null);
    let mut asks_for_connections = false;
    for row in rows {
        let Some(session) = number(row, "session_id") else { continue };
        let (basis, request) = (number(row, "scope_basis"), number(row, "request_id"));
        let state = words(row, "native_session_state").or_else(|| words(row, "state")).unwrap_or_default();
        let login = words(row, "session_generation").unwrap_or_default();
        let database = match basis {
            Some(3) => OWN_DATABASE,
            Some(4) => ELSEWHERE,
            _ => number(row, "session_database_id").unwrap_or(OWN_DATABASE),
        };
        let who = (session, login.clone());
        if row.get(OF_THE_SERVER).is_none() && !sessions.iter().any(|(known, _)| *known == who) {
            let open = number(row, "open_transaction_count").unwrap_or(0);
            sessions.push((who, format!("{session},{database},{open},{login},{state};")));
            if let Some(id) = words(row, "transaction_id").or(number(row, "transaction_id").map(|id| id.to_string())) {
                let by_user = u8::from(row.get("transaction_opened_by_user") != Some(&Val::Bool(false)));
                let log = number(row, "transaction_log_bytes").unwrap_or(0);
                of_sessions += &format!("{session},{id},{by_user};");
                begun += &format!("{id},{};", words(row, "transaction_start").unwrap_or_default());
                in_databases += &format!("{id},{OWN_DATABASE},{log};");
            }
            if let Some(known) = row.get("idle_connection_scope") {
                (asks_for_connections, scope) = (true, known.clone());
                visibility = row.get("idle_connection_visibility").cloned().unwrap_or(Val::Null);
                if let Some(id) = words(row, "idle_connection_id") {
                    let connected = words(row, "idle_connected_without_offset").unwrap_or_default();
                    connections += &format!("{session},{id},{connected};");
                }
            }
        }
        let wait = words(row, "wait_type").unwrap_or_default();
        let numbers = ["blocking_session_id", "wait_ms", "elapsed_ms"].map(|name| number(row, name).unwrap_or(0));
        let started = words(row, "request_generation").unwrap_or_else(|| login.clone());
        let [blocker, wait_ms, elapsed_ms] = numbers;
        let [pages, group] = [RESERVED_PAGES, REQUEST_GROUP]
            .map(|name| number(row, name).map(|value| value.to_string()).unwrap_or_default());
        if let Some(request) = request {
            let database = if basis == Some(6) { database } else { OWN_DATABASE };
            requests += &format!(
                "{session},{request},{database},{blocker},{wait},{wait_ms},{elapsed_ms},{started},{state},{pages},{group};"
            );
        } else if number(row, "no_current_request") == Some(0) {
            requests += &format!("{session},0,{ELSEWHERE},0,,0,0,{started},{state},0,;");
        }
    }
    let first = rows.first();
    let at = first.and_then(|row| words(row, "native_observed_at")).unwrap_or_else(|| "2020-01-01T08:00:00".into());
    let mut columns = vec![
        (AT, Val::Text(at)),
        (DATABASE, Val::Int(OWN_DATABASE)),
        (SESSIONS, Val::Text(sessions.into_iter().map(|(_, entry)| entry).collect())),
        (REQUESTS, Val::Text(requests)),
        ("session_transactions", Val::Text(of_sessions)),
        ("begun_transactions", Val::Text(begun)),
        ("database_transactions", Val::Text(in_databases)),
        ("refused_transactions", Val::Null),
    ];
    if asks_for_connections {
        let list = if visibility == Val::Bool(true) { Val::Text(connections) } else { Val::Null };
        columns.extend([
            ("idle_connection_scope", scope),
            ("idle_connection_visibility", visibility),
            ("idle_connections", list),
        ]);
    }
    NativeRow::of(&columns)
}

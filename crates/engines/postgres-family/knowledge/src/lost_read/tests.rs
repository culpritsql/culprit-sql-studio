use super::*;
use culprit_model::{
    Error, ErrorCode,
    error::{DatabaseCode, DatabaseFailure},
};

const SERVER: &str = "2026-01-01T00:00:00.000001Z";
const LOGIN: &str = "2026-01-02T00:00:00.000001Z";
const RECORDED: &str = "2026-01-02T00:00:00.500000Z";
/// A microsecond after the backend was written down.
const RESTARTED: &str = "2026-01-02T00:00:00.500001Z";
const NAME: &str = "cluster:timeline";

fn backend(pid: i32) -> Backend {
    Backend { pid, started: Some(LOGIN.into()), server_started: SERVER.into() }
}

fn lost(pid: i32) -> RecordedBackend {
    RecordedBackend { backend: backend(pid), recorded_at: RECORDED.into(), server: Some(NAME.into()) }
}

fn seen(pid: i32, state: Option<&str>) -> SeenBackend {
    SeenBackend { backend: backend(pid), state: state.map(Into::into), asks: false, lost: true }
}

fn me() -> SeenBackend {
    SeenBackend { asks: true, lost: false, ..seen(1, Some("active")) }
}

fn end(lost: &[RecordedBackend], opening: bool, seen: &[SeenBackend]) -> ReadEnd {
    answer(lost, opening, &me().backend, None, seen)
}

fn row(name: &str, value: &str) -> Row {
    Row::from_fields([(name.into(), Some(value.into()))])
}

fn unknown(reason: EndUnknown) -> ReadEnd {
    ReadEnd::Unknown(reason)
}

fn recorded(lost: &[RecordedBackend]) -> RecordedSessions {
    let mut sessions = RecordedSessions::default();
    lost.iter().for_each(|lost| sessions.add(RecordedSession::new(serde_json::to_string(lost).unwrap())));
    sessions
}

#[test]
fn a_session_has_a_name_only_if_the_login_and_the_backend_agree() {
    let answered = |started: &str, server: &str| {
        row(
            "session",
            &format!(
                r#"{{"backend":{{"pid":7,"started":{started},"server_started":"{SERVER}"}},"recorded_at":"{RECORDED}","server":{server}}}"#
            ),
        )
    };
    let (login, server) = (format!("\"{LOGIN}\""), format!("\"{NAME}\""));
    let named = |row: &Row, login| session(row, login).map(|name| serde_json::from_str(name.as_str()).unwrap());
    assert_eq!(named(&answered(&login, &server), Some(7)), Some(lost(7)));
    assert_eq!(named(&answered(&login, "null"), Some(7)), Some(RecordedBackend { server: None, ..lost(7) }));
    assert_eq!(session(&answered(&login, &server), Some(8)), None, "a pooler answered the login");
    assert_eq!(session(&answered(&login, &server), None), None);
    assert_eq!(session(&answered("null", &server), Some(7)), None);
}

#[test]
fn the_limit_is_the_one_that_the_server_reads_back() {
    let who = serde_json::to_string(&lost(7)).unwrap();
    let limit = |statement: Option<&str>, sending: Option<&str>| {
        let fields = [
            ("session".into(), Some(who.clone())),
            ("statement_timeout".into(), statement.map(Into::into)),
            ("sending_timeout".into(), sending.map(Into::into)),
        ];
        session(&Row::from_fields(fields), Some(7)).expect("the session has a name in any case").limit()
    };
    let read_back = |statement_ms, sending_ms| {
        Some(StatementLimit { session: 7, ends: EndsAtLimit::All, statement_ms, sending_ms })
    };
    for (setting, milliseconds) in
        [("0", 0), ("1500ms", 1_500), ("20s", 20_000), ("5min", 300_000), ("2h", 7_200_000), ("1d", 86_400_000)]
    {
        assert_eq!(limit(Some(setting), Some("60000")), read_back(milliseconds, 60_000), "{setting}");
    }
    for unclear in [None, Some(""), Some("20"), Some("20 s"), Some("-1s"), Some("20us"), Some("99999999999999999999s")]
    {
        assert_eq!(limit(unclear, Some("60000")), None, "{unclear:?}");
    }
    for own in [1, 1_200_000] {
        assert_eq!(limit(Some("1s"), Some(&own.to_string())), read_back(1_000, own), "the server's own value counts");
    }
    for without in [None, Some("0"), Some("-1"), Some("60s")] {
        assert_eq!(
            limit(Some("1s"), without),
            None,
            "a client that no longer reads could keep the statement: {without:?}"
        );
    }
}

#[test]
fn a_session_reads_its_limits_back_and_keeps_the_sending_limit_of_its_server() {
    let sql = identify(None);
    assert!(sql.contains("pg_catalog.current_setting('statement_timeout') AS statement_timeout"));
    let own = "pg_catalog.current_setting('tcp_user_timeout', true)";
    let expected = format!(
        "CASE WHEN pg_catalog.texteq({own},'0') THEN pg_catalog.set_config('tcp_user_timeout','60000',false) \
         ELSE {own} END AS sending_timeout"
    );
    assert!(sql.contains(&expected), "{sql}");
}

#[test]
fn a_backend_that_is_idle_or_gone_has_ended() {
    let end = |rows: &[SeenBackend]| end(&[lost(7)], false, rows);
    assert_eq!(end(&[me()]), ReadEnd::Ended);
    for state in ["idle", "idle in transaction", "idle in transaction (aborted)"] {
        assert_eq!(end(&[me(), seen(7, Some(state))]), ReadEnd::Ended, "{state}");
    }
    for state in ["active", "fastpath function call"] {
        assert_eq!(end(&[me(), seen(7, Some(state))]), ReadEnd::Running, "{state}");
    }
    let mut again = seen(7, Some("active"));
    again.backend.started = Some(RESTARTED.into());
    assert_eq!(end(&[me(), again]), ReadEnd::Ended, "another backend has its process ID now");
}

#[test]
fn a_backend_that_the_login_cant_see_stays_unknown() {
    let mut other_login = seen(7, None);
    other_login.backend.started = None;
    for hidden in [other_login, seen(7, None), seen(7, Some("disabled"))] {
        assert_eq!(end(&[lost(7)], false, &[me(), hidden]), unknown(EndUnknown::Hidden));
    }
}

#[test]
fn a_restart_of_the_same_server_ends_a_read() {
    let end = |lost: &RecordedBackend, server_started: &str, server| {
        let now = Backend { server_started: server_started.into(), ..me().backend };
        // The restarted server gave the process ID to somebody else.
        answer(std::slice::from_ref(lost), false, &now, server, &[me(), seen(7, Some("active"))])
    };
    let other = unknown(EndUnknown::OtherProcess);
    assert_eq!(end(&lost(7), RESTARTED, Some(NAME)), ReadEnd::Ended);
    assert_eq!(end(&lost(7), SERVER, Some(NAME)), ReadEnd::Running, "the same process still runs it");
    assert_eq!(end(&lost(7), RECORDED, Some(NAME)), other, "a copy that already ran when the read began");
    assert_eq!(end(&lost(7), RESTARTED, Some("cluster:another timeline")), other, "a promoted standby");
    assert_eq!(end(&lost(7), RESTARTED, None), other, "a server in recovery");
    assert_eq!(end(&RecordedBackend { server: None, ..lost(7) }, RESTARTED, None), other);
}

#[test]
fn a_running_backend_outweighs_every_other_answer() {
    let hidden = || seen(8, None);
    let rows = [me(), hidden(), seen(9, Some("active"))];
    assert_eq!(end(&[lost(7), lost(8), lost(9)], false, &rows), ReadEnd::Running);
    assert_eq!(end(&[lost(7), lost(8)], false, &[me(), hidden()]), unknown(EndUnknown::Hidden));
}

#[test]
fn a_login_that_was_lost_waits_for_the_other_sessions_of_culprit() {
    let other = || SeenBackend { lost: false, ..seen(5, Some("active")) };
    assert_eq!(end(&[], true, &[me(), other()]), ReadEnd::Running);
    assert_eq!(end(&[], true, &[me()]), ReadEnd::Ended);
    // A session with a name of its own is no reason to wait for others.
    assert_eq!(end(&[lost(7)], false, &[me(), other()]), ReadEnd::Ended);
    assert_eq!(end(&[lost(7)], true, &[me(), seen(7, Some("idle"))]), ReadEnd::Ended);
}

#[test]
fn a_record_that_doesnt_name_every_session_leaves_nothing_to_ask() {
    let mut sessions = recorded(&[lost(7)]);
    assert_eq!(lost_backends(&sessions).unwrap(), [lost(7)]);
    let unnamed = RecordedSessions { unnamed: true, ..sessions.clone() };
    assert!(lost_backends(&unnamed).is_none());
    sessions.add(RecordedSession::new("something else".into()));
    assert!(lost_backends(&sessions).is_none());
}

/// Answers the question with this backend, and the name of its server with that reply.
struct Server {
    process: Option<Backend>,
    /// Culprit's other sessions, which run something.
    others: Vec<Backend>,
    name: fn() -> Result<Vec<Row>>,
    asked_for_its_name: bool,
}

#[async_trait::async_trait]
impl QueryRead for Server {
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        assert_eq!(sql, "SELECT the_name AS server");
        self.asked_for_its_name = true;
        (self.name)()
    }
    async fn query_array_rows(&mut self, sql: &str, _: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        assert!(sql.ends_with(&format!("LIMIT {limit}")), "{sql}");
        // Every lost session, the one that asks and another one. A busy server still sends a short answer.
        assert!((RecordedSessions::MAX + 2..=64).contains(&limit), "{limit}");
        let row = |backend: &Backend, asks: bool| {
            let backend = serde_json::to_string(backend).unwrap();
            row("session", &format!(r#"{{"backend":{backend},"state":"active","asks":{asks},"lost":false}}"#))
        };
        let me = self.process.iter().map(|me| row(me, true));
        Ok(me.chain(self.others.iter().map(|other| row(other, false))).collect())
    }
}

#[tokio::test]
async fn a_server_is_asked_for_its_name_only_after_another_process_answered() {
    let restarted = || Backend { server_started: RESTARTED.into(), ..backend(1) };
    let refused =
        || Err(Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Other, Some(DatabaseCode::Number(42501))));
    let gone = || Err(Error::new(ErrorCode::ConnectionFailed, String::new()));
    let named = || Ok(vec![row("server", NAME)]);
    let unnamed = || RecordedBackend { server: None, ..lost(7) };
    let other = Some(unknown(EndUnknown::OtherProcess));
    type Answer = fn() -> Result<Vec<Row>>;
    let cases: [(_, _, Answer, _, _); 6] = [
        (lost(7), Some(backend(1)), named, false, Some(ReadEnd::Ended)),
        (lost(7), Some(restarted()), named, true, Some(ReadEnd::Ended)),
        (lost(7), Some(restarted()), refused, true, other),
        (lost(7), Some(restarted()), gone, true, None),
        (unnamed(), Some(restarted()), named, false, other),
        (lost(7), None, named, false, Some(unknown(EndUnknown::Hidden))),
    ];
    for (lost, process, name, asked_for_its_name, expected) in cases {
        let mut server = Server { process, others: vec![], name, asked_for_its_name: false };
        assert_eq!(ask(&mut server, &recorded(&[lost]), "the_name").await.ok(), expected);
        assert_eq!(server.asked_for_its_name, asked_for_its_name, "{expected:?}");
    }
}

#[tokio::test]
async fn only_a_lost_login_waits_for_what_the_other_sessions_run() {
    for (opening, expected) in [(0, ReadEnd::Ended), (1, ReadEnd::Running)] {
        let name = || unreachable!("the same process answers");
        let mut server =
            Server { process: Some(backend(1)), others: vec![backend(5)], name, asked_for_its_name: false };
        let sessions = RecordedSessions { opening, ..recorded(&[lost(7)]) };
        assert_eq!(ask(&mut server, &sessions, "the_name").await.unwrap(), expected, "{opening}");
    }
}

#[test]
fn a_row_that_isnt_one_is_no_answer() {
    let good = row(
        "session",
        &format!(
            r#"{{"backend":{{"pid":7,"started":null,"server_started":"{SERVER}"}},"state":null,"asks":false,"lost":true}}"#
        ),
    );
    assert_eq!(seen_backends(std::slice::from_ref(&good)).unwrap().len(), 1);
    assert!(seen_backends(&[good, row("session", "{}")]).is_err());
}

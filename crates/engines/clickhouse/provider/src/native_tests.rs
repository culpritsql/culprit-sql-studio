//! These tests run only against the server that dev/smoke-clickhouse-source.py starts.
use crate::{ClickHouseProvider, client::QueryOutput};
use culprit_clickhouse_knowledge::reads::{Columns, DeclaredRead, Session, can_give_up_a_lock, server_version};
use culprit_model::{AuthKind, ErrorCode};
use culprit_protocol::{
    CollectionBudget, CollectionStop, SourceShutdown,
    connection::ConnectionSpec,
    lost_read::{RecordedSessions, SessionJournal},
};
use lost_read::Login::{self, Admin, Limited};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

#[expect(dead_code, reason = "no time limit ends a hold of this engine")]
#[path = "../../../../../tests/support/lost_read.rs"]
mod lost_read;

fn server() -> u16 {
    lost_read::environment("CULPRIT_TEST_CLICKHOUSE_PORT").parse().unwrap()
}

fn login(login: Login, port: u16) -> ClickHouseProvider {
    login_to(None, login, port)
}

fn login_to(database: Option<&str>, login: Login, port: u16) -> ClickHouseProvider {
    let (user, password) = login.credentials();
    let spec = ConnectionSpec {
        engine: Some(culprit_clickhouse_portable::ID),
        host: "127.0.0.1".into(),
        port: Some(port),
        database: database.map(Into::into),
        user: Some(user),
        password: Some(password.into()),
        auth: AuthKind::PASSWORD,
        options: [("sslmode".to_owned(), "disable".to_owned())].into(),
        ..Default::default()
    };
    ClickHouseProvider::new(&spec).unwrap()
}

/// ClickHouse refuses to sleep longer than three seconds for one block. It takes these one after another.
async fn sleep(provider: ClickHouseProvider, journal: Arc<dyn SessionJournal>) -> SourceShutdown {
    provider.journal_sessions(journal);
    let budget = CollectionBudget { statement_timeout_ms: 30_000, ..Default::default() };
    let client = provider.client.with_budget(&budget, None).unwrap();
    let seconds = lost_read::STATEMENT.as_secs() / 4;
    let parts = (0..4).map(|part| format!("(SELECT sleep({seconds}.0{part}))")).collect::<Vec<_>>();
    let statement = format!("/* culprit */ SELECT {}\nFORMAT JSON", parts.join(","));
    assert!(client.dispatch(statement, vec![], QueryOutput::Native).await.is_err());
    provider.source_shutdown()
}

#[tokio::test]
#[ignore = "requires the owned ClickHouse fixture"]
async fn question_about_a_cut_read_is_answered_for_a_login_without_extra_rights() {
    let read = async |port, journal| sleep(login(Limited, port), journal).await;
    let ask = async |sessions: &RecordedSessions| login(Limited, server()).lost_read(sessions).await;
    lost_read::a_cut_read_runs_until_its_server_says_that_it_ended(server(), read, ask).await;
}

#[tokio::test]
#[ignore = "requires the owned ClickHouse fixture"]
async fn question_about_the_read_of_another_login_stays_open() {
    let read = async |port, journal| sleep(login(Admin, port), journal).await;
    let ask = async |who, sessions: &RecordedSessions| login(who, server()).lost_read(sessions).await;
    lost_read::a_login_that_cant_see_the_read_doesnt_end_it(server(), read, ask).await;
}

/// The fixture runs a long read of a table in `orders`, and a statement that wants to change that table waits for it.
/// Every further read of the table waits behind that one, and so does the list of its columns. The fixture then checks
/// that the change still waits.
#[tokio::test]
#[ignore = "requires the owned ClickHouse fixture"]
async fn list_of_columns_never_lets_a_change_in_while_a_table_is_locked() {
    let provider = login_to(Some("orders"), Limited, server());
    let version = server_version(&provider.client).await.unwrap();
    let limit = Duration::from_secs(4);
    let budget = CollectionBudget { statement_timeout_ms: 4_000, ..Default::default() };
    let client = provider.client.with_budget(&budget, None).unwrap();
    let parameters = vec![("row_limit", "100".into())];
    let started = Instant::now();
    let columns = client.query(Columns::READ.statements[0], parameters).await;
    let error = columns.map(|answer| answer.len()).expect_err("the table is locked");
    let took = started.elapsed();
    if can_give_up_a_lock(&version) {
        assert_eq!(error.code, ErrorCode::Timeout, "{error}");
        assert_eq!(error.hint, Some(culprit_model::t!("provider.clickhouse.table_lock")), "it ended the read itself");
        assert!(took >= limit / 2 && took < limit, "the list of columns took {took:?}");
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    } else {
        assert!(took >= limit, "the list of columns took {took:?}");
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed, "{error}");
        assert_eq!(provider.source_shutdown(), SourceShutdown::Unconfirmed, "it still waits for the table");
    }
}

/// The fixture gives this login a profile that doesn't let a statement choose how long it waits for a lock.
#[tokio::test]
#[ignore = "requires the owned ClickHouse fixture"]
async fn login_whose_profile_fixes_the_lock_limit_still_reads() {
    let provider = login_to(Some("orders"), Limited, server());
    server_version(&provider.client).await.unwrap();
    let client = provider.client.with_budget(&CollectionBudget::default(), None).unwrap();
    for _ in 0..2 {
        let parameters = vec![("row_limit", "100".into())];
        client.query(Columns::READ.statements[0], parameters).await.unwrap();
    }
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
}

/// The fixture names ClickHouse's ports for its own protocol and those of MySQL and PostgreSQL. One of the two logins
/// has a profile that doesn't let a result have two rows.
#[tokio::test]
#[ignore = "requires the owned ClickHouse fixture"]
async fn a_wrong_port_and_a_result_that_is_too_large_never_block_the_connection() {
    let ports = lost_read::environment("CULPRIT_TEST_CLICKHOUSE_OTHER_PORTS");
    let ports = ports.split(',').map(|port| port.parse().unwrap()).collect::<Vec<u16>>();
    assert_eq!(ports.len(), 3);
    for port in ports {
        let provider = login(Limited, port);
        let error = provider.run("SELECT 1", 10).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::ConnectionFailed, "{port}: {error}");
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent, "{port}: {error}");
    }
    let too_large = "SELECT repeat(repeat('7', 1000), 9000)";
    for (who, statement) in [(Admin, too_large), (Limited, "SELECT number FROM numbers(2)")] {
        let provider = login(who, server());
        let error = provider.run(statement, 10).await.unwrap_err();
        assert_eq!(error.hint, Some(culprit_model::t!("provider.clickhouse.ask_for_less")), "{who:?}: {error}");
        assert_eq!(provider.run("SELECT 7", 10).await.unwrap().rows, [[7]], "{who:?}: the next one runs");
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent, "{who:?}");
    }
}

#[tokio::test]
#[ignore = "requires the owned ClickHouse fixture, and restarts it"]
async fn restarted_server_has_ended_a_cut_read() {
    let read = async |port, journal| sleep(login(Limited, port), journal).await;
    let ask = async |port, sessions: &RecordedSessions| login(Limited, port).lost_read(sessions).await;
    lost_read::a_restart_ends_a_read(server(), read, ask).await;
}

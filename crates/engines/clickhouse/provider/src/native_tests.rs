//! These tests run only against the server that dev/smoke-clickhouse-source.py starts.
use crate::{ClickHouseProvider, client::QueryOutput};
use culprit_model::AuthKind;
use culprit_protocol::{
    CollectionBudget, SourceShutdown,
    connection::ConnectionSpec,
    lost_read::{RecordedSessions, SessionJournal},
};
use lost_read::Login::{self, Admin, Limited};
use std::sync::Arc;

#[path = "../../../../../tests/support/lost_read.rs"]
mod lost_read;

fn server() -> u16 {
    lost_read::environment("CULPRIT_TEST_CLICKHOUSE_PORT").parse().unwrap()
}

fn login(login: Login, port: u16) -> ClickHouseProvider {
    let (user, password) = login.credentials();
    let spec = ConnectionSpec {
        engine: Some(culprit_clickhouse_portable::ID),
        host: "127.0.0.1".into(),
        port: Some(port),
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
    let ask = async |sessions: &RecordedSessions| login(Limited, server()).lost_read(sessions).await;
    lost_read::a_login_that_cant_see_the_read_doesnt_end_it(server(), read, ask).await;
}

#[tokio::test]
#[ignore = "requires the owned ClickHouse fixture, and restarts it"]
async fn restarted_server_has_ended_a_cut_read() {
    let read = async |port, journal| sleep(login(Limited, port), journal).await;
    let ask = async |port, sessions: &RecordedSessions| login(Limited, port).lost_read(sessions).await;
    lost_read::a_restart_ends_a_read(server(), read, ask).await;
}

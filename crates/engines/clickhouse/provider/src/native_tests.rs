//! These tests run only against the server that dev/smoke-clickhouse-source.py starts.
use crate::{ClickHouseProvider, client::QueryOutput};
use culprit_clickhouse_knowledge::{
    evidence::{ClickHouseInvestigation, ClickHouseObservation, ClickHouseRequestIdentity},
    reads::{
        Asked, Columns, DeclaredCapture, DeclaredRead, Effort, HISTORY_MINUTES, Identity, Recorded, SAVED_READS,
        Session, Window, can_give_up_a_lock, failures::Failures, server_version,
    },
};
use culprit_model::{
    AuthKind, ErrorCode,
    coverage::{FailureKindsPart, SourcePart},
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, SourceShutdown,
    connection::ConnectionSpec,
    lost_read::{RecordedSessions, SessionJournal},
};
use leaving::{Leaves, Leaving};
use lost_read::Login::{self, Admin, Limited};
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

#[expect(dead_code, reason = "no time limit ends a hold of this engine")]
#[path = "../../../../../tests/support/lost_read.rs"]
mod lost_read;

#[path = "../../../../../tests/support/leaving.rs"]
mod leaving;

mod scripted_rows;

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

/// Both ways in which a person leaves a statement end it on the server. Whoever stays also learns that it has ended.
#[tokio::test]
#[ignore = "requires the owned ClickHouse fixture"]
async fn a_statement_ends_with_its_caller_and_whoever_stays_is_told() {
    const ENDLESS: &str =
        "SELECT count() AS culprit_endless FROM numbers(1000000000000) WHERE cityHash64(number) % 1000 = 7";
    // A login sees its own statements in this list.
    const LIST: &str = "SELECT count() > 0 AS running FROM system.processes \
                        WHERE query LIKE '%culprit_endless%' AND query NOT LIKE '%system.processes%'";
    let observer = login(Limited, server());
    let runs = async || observer.run(LIST, 1).await.unwrap().rows == [[1]];
    let until_runs = async |expected: bool| {
        let reached = async {
            while runs().await != expected {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let waited = tokio::time::timeout(Duration::from_secs(5), reached).await;
        waited.unwrap_or_else(|_| panic!("never saw running = {expected}"));
    };
    for leaves in [Leaves::AtOnce, Leaves::WithTheAnswer] {
        let provider = Arc::new(login(Limited, server()));
        let owner = provider.clone();
        let leaving = Leaving::start(leaves, async move { owner.run(ENDLESS, 10).await });
        until_runs(true).await;
        if leaving.leave(ENDLESS).await {
            assert!(!runs().await, "the server has said that it ended");
            assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
            assert_eq!(provider.run("SELECT 7", 10).await.unwrap().rows, [[7]], "the next one runs");
        } else {
            until_runs(false).await;
            assert_eq!(provider.source_shutdown(), SourceShutdown::Unconfirmed, "nobody waited for the proof");
        }
    }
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
    let columns = client.query(Columns::READ.statements[0], parameters, Columns::READ.reach).await;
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
        client.query(Columns::READ.statements[0], parameters, Columns::READ.reach).await.unwrap();
    }
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
}

/// The fixture names ClickHouse's ports for its own protocol and those of MySQL and PostgreSQL, as far as the release
/// answers there. One of the two logins has a profile that doesn't let a result have two rows.
#[tokio::test]
#[ignore = "requires the owned ClickHouse fixture"]
async fn a_wrong_port_and_a_result_that_is_too_large_never_block_the_connection() {
    let ports = lost_read::environment("CULPRIT_TEST_CLICKHOUSE_OTHER_PORTS");
    let ports = ports.split(',').map(|port| port.parse().unwrap()).collect::<Vec<u16>>();
    assert!(ports.len() >= 2, "{ports:?}");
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

/// The fixture fills the log of queries, for each of these databases but the last one with more failures than one read
/// shows. Five failures of a kind are enough for an incident if they are one in a hundred of its runs.
#[tokio::test]
#[ignore = "requires the owned ClickHouse fixture"]
async fn failures_open_an_incident_however_many_there_are() {
    let no_room = FailureKindsPart { read: 128, of: 300, enough_left_out: 172 };
    let first_rows = || Some(SourcePart::FirstRows { of: None });
    for (database, kinds, most, incidents, part) in [
        ("many_kinds", 64, (5, 5), 64, first_rows()),
        ("always_fails", 1, (13_000, 13_000), 1, first_rows()),
        ("noisy_and_rare", 2, (13_000, 13_000), 2, first_rows()),
        ("no_room", 128, (5, 5), 128, Some(SourcePart::FailureKinds(no_room))),
        ("rarely_fails", 1, (50, 10_000), 0, None),
    ] {
        let provider = login_to(Some(database), Limited, server());
        let client = provider.client.with_budget(&CollectionBudget::default(), None).unwrap();
        let owner = Identity::read(&client).await.unwrap();
        let window = Window::ending(owner.clock().unwrap(), HISTORY_MINUTES).unwrap();
        let failures = Failures::SAVED;
        let (asked, mut effort) = (Asked::about(&owner, &window, ""), Effort::of(1));
        let read = failures.capture(&client, &asked, &window, failures.read.row_limit, &mut effort).await.unwrap();
        let mut found = BTreeMap::<String, Vec<&ClickHouseObservation>>::new();
        for row in &read.rows {
            found.entry(row.incident_subject().unwrap()).or_default().push(row);
        }
        let opens = |rows: &&Vec<&ClickHouseObservation>| {
            let extent = rows.iter().map(|row| row.incident_extent()).reduce(|all, one| all.and(one)).unwrap();
            rows[0].incident().unwrap().declared().limit.is_reached_by(&extent)
        };
        let counted = read.rows.iter().map(|row| match row {
            ClickHouseObservation::Failure(row) => row.counted.map(|counted| (counted.failures, counted.runs)).unwrap(),
            other => panic!("a failed query, not {other:?}"),
        });
        assert_eq!((found.len(), counted.max().unwrap()), (kinds, most), "{database}");
        assert_eq!(found.values().filter(opens).count(), incidents, "{database}");
        assert_eq!(read.part, part, "{database}");
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent, "{database}");
    }
}

/// A table or a column that this release doesn't have fails here, so nobody has to list a new read for it.
#[tokio::test]
#[ignore = "requires the owned ClickHouse fixture"]
async fn a_server_answers_every_read_of_the_table() {
    let provider = login_to(Some("orders"), Limited, server());
    let budget = CollectionBudget::default();
    let client = provider.client.with_budget(&budget, None).unwrap();
    let owner = Identity::read(&client).await.unwrap();
    let window = Window::ending(owner.clock().unwrap(), HISTORY_MINUTES).unwrap();
    let until = owner.clock().unwrap().timestamp_micros();
    let run = |ended_us| ClickHouseRequestIdentity {
        node: owner.node.clone(),
        database: owner.database.clone(),
        query_id: "nobody-sent-this".into(),
        started_us: ended_us - 1_000_000,
        ended_us,
    };
    let focus = ClickHouseInvestigation {
        target: owner.target("127.0.0.1", server()),
        request: run(until),
        mentioned: None,
        table: Some("events".into()),
        earlier_request: Some(run(until - 2_000_000)),
    };
    let execution = serde_json::from_value(serde_json::json!({
        "endpoint": null, "node": owner.node, "query_id": focus.request.query_id, "family": "42",
        "started_us": focus.request.started_us, "ended_us": until, "outcome": "ExceptionWhileProcessing",
        "exception_code": 252, "exception_name": "TOO_MANY_PARTS", "query_duration_ms": 1000, "read_rows": 0,
        "read_bytes": 0, "written_rows": 0, "written_bytes": 0, "memory_usage": 0, "profile": {}, "tables": [],
        "user": "", "application": "", "host": "", "statement": "", "statement_complete": 1, "statement_closed": 1,
    }));
    let asked = Asked {
        max_plan_bytes: budget.max_plan_bytes,
        recorded: Some(Recorded { focus: &focus, execution: Some(&execution.unwrap()) }),
        ..Asked::about(&owner, &window, "")
    };
    let mut wrong = vec![];
    for saved in SAVED_READS {
        let most = saved.read.row_limit;
        if let Err(error) = saved.capture(&client, &asked, &window, most, &mut Effort::of(2)).await {
            wrong.push(format!("{}: {error:?}", saved.read.source.name));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
#[ignore = "requires the owned ClickHouse fixture, and restarts it"]
async fn restarted_server_has_ended_a_cut_read() {
    let read = async |port, journal| sleep(login(Limited, port), journal).await;
    let ask = async |port, sessions: &RecordedSessions| login(Limited, port).lost_read(sessions).await;
    lost_read::a_restart_ends_a_read(server(), read, ask).await;
}

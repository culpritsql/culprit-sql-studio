//! A client that has stopped, one that takes a row each second, and one that has stopped and may do so for five seconds only.
use super::*;
use culprit_model::Counter;
use culprit_mysql_knowledge::reads::{
    Flavor,
    capture::recipes::{DECLARED, Server},
};
use mysql_async::{Conn, OptsBuilder, prelude::Queryable};
use std::time::Duration;

/// The poll asks only about requests that have run for 50 seconds.
const LONG: Duration = Duration::from_secs(52);
const BETWEEN: Duration = Duration::from_secs(10);
/// Longer than this test.
pub(super) const PATIENT: u32 = 600;
const IMPATIENT: u32 = 5;
const SIXTEEN: &str =
    "(SELECT 0 UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5
    UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9 UNION ALL SELECT 10 UNION ALL SELECT 11
    UNION ALL SELECT 12 UNION ALL SELECT 13 UNION ALL SELECT 14 UNION ALL SELECT 15)";

/// The session of a client that asks for 256 MB and waits so long after each row.
pub(super) async fn client(
    opts: &OptsBuilder,
    name: &str,
    limit: u32,
    waits: Duration,
) -> (String, tokio::task::JoinHandle<()>) {
    let mut conn = Conn::new(opts.clone()).await.unwrap();
    conn.query_drop(format!("SET SESSION net_write_timeout={limit}")).await.unwrap();
    let id = conn.id().to_string();
    let sql = format!("SELECT REPEAT('x', 1048576) AS {name} FROM {SIXTEEN} a CROSS JOIN {SIXTEEN} b");
    let reads = tokio::spawn(async move {
        let mut rows = conn.query_iter(sql).await.unwrap();
        while let Ok(Some(_)) = rows.next().await {
            tokio::time::sleep(waits).await;
        }
    });
    (id, reads)
}

/// A poll in which both wait. The slow one also runs for a moment now and then.
async fn both_wait(provider: &crate::MysqlProvider, ids: [&str; 2]) -> Box<ActivityFrame<MysqlActivityPoint>> {
    for _ in 0..50 {
        let (frame, _) = activity(provider).await;
        let waits = |id: &str| frame.rows.iter().any(|row| row.key.session.id == id && row.wait.is_some());
        if ids.into_iter().all(waits) {
            return frame;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("no poll says that both wait for their clients")
}

fn session<'f>(frame: &'f ActivityFrame<MysqlActivityPoint>, id: &str) -> &'f MysqlActivityPoint {
    frame.rows.iter().find(|row| row.key.session.id == id).unwrap()
}

fn sent(row: &MysqlActivityPoint) -> u64 {
    row.request_counters.as_ref().unwrap().rows_sent.map(Counter::get).expect("the server counts the rows")
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_client_that_takes_no_rows_is_told_from_a_slow_one_by_the_rows_that_the_server_has_sent() {
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let aborted = "SHOW GLOBAL STATUS LIKE 'Aborted_clients'";
    let (_, before): (String, u64) = admin.query_first(aborted).await.unwrap().unwrap();
    // The driver names its application only without encryption.
    let opts = OptsBuilder::from_opts(admin.opts().clone())
        .ssl_opts(None)
        .db_name(Some("culprit_smoke"))
        .connect_attribute("program_name", "exporter");
    let (stopped, stands) = client(&opts, "takes_nothing", PATIENT, LONG * 10).await;
    let (slow, takes) = client(&opts, "takes_its_time", PATIENT, Duration::from_secs(1)).await;
    let (ended, gives_up) = client(&opts, "takes_too_long", IMPATIENT, LONG * 10).await;

    let (early, _) = activity(&provider).await;
    assert_eq!(session(&early, &stopped).wait, None, "{version}: no incident can come of it yet, so nobody asks");
    tokio::time::sleep(LONG).await;
    let first = both_wait(&provider, [&stopped, &slow]).await;
    tokio::time::sleep(BETWEEN).await;
    let second = both_wait(&provider, [&stopped, &slow]).await;

    let state = if version.contains("MariaDB") { "Writing to net" } else { "Sending to client" };
    for frame in [&first, &second] {
        assert_eq!(frame.snapshot.coverage.unread_client_waits, None, "{version}");
        assert!(!frame.rows.iter().any(|row| row.key.session.id == ended), "{version}: the server ended it");
        assert!(frame.snapshot.counted.waiting.is_none_or(|waiting| waiting >= 2), "{version}");
        for id in [&stopped, &slow] {
            let row = session(frame, id);
            assert_eq!(row.wait.as_ref().unwrap().native_type.as_deref(), Some(state), "{version}");
            let application = row.client.as_ref().unwrap().application.as_deref();
            assert_eq!(application, Some("exporter"), "{version}");
        }
    }
    let rows = [&stopped, &slow].map(|id| [&first, &second].map(|frame| session(frame, id)));
    for [first, second] in rows {
        assert_eq!(first.key, second.key, "{version}: it's the same request");
        assert!(second.elapsed_ms > first.elapsed_ms, "{version}");
    }
    let [stood, moved] = rows.map(|both| both.map(sent));
    println!("{version}: rows sent to the one that has stopped {stood:?}, and to the slow one {moved:?}");
    assert_eq!(stood[0], stood[1], "{version}");
    assert!(moved[0] < moved[1], "{version}: {moved:?}");

    // MySQL 8 also has a list that holds nobody up. This is why the poll doesn't take it.
    let list = format!("SELECT STATE FROM performance_schema.processlist WHERE ID={stopped}");
    if let Ok(said) = admin.query_first::<Option<String>, _>(list).await {
        println!("{version}: performance_schema.processlist says {said:?}");
        assert_ne!(said.flatten().as_deref(), Some(state), "{version}");
    }
    print_the_answer(&mut admin, &version).await;
    let (_, after): (String, u64) = admin.query_first(aborted).await.unwrap().unwrap();
    assert!(after > before, "{version}: {before} and then {after}");
    left_by_the_ended_one(&mut admin, &version).await;

    for id in [stopped, slow] {
        let _ = admin.query_drop(format!("KILL {id}")).await;
    }
    for reads in [stands, takes, gives_up] {
        reads.abort();
    }
    admin.disconnect().await.unwrap();
}

/// The rows of those who wait for their client, as the poll reads them.
pub(super) async fn waiting_clients(admin: &mut Conn, version: &str) -> Vec<mysql_async::Row> {
    let poll = DECLARED.iter().find(|read| read.id == "mysql.activity").unwrap();
    let statements = poll.statements(Server { flavor: Flavor::of_version(version), version }).unwrap();
    let clients = statements.iter().find(|sql| sql.contains("session_connect_attrs")).unwrap();
    let clients = culprit_mysql_knowledge::activity::of_database(clients, "culprit_smoke").unwrap();
    admin.query(clients).await.unwrap()
}

/// They are printed with the types of their columns. The scripted servers of other tests answer like this.
async fn print_the_answer(admin: &mut Conn, version: &str) {
    let rows = waiting_clients(admin, version).await;
    assert!(rows.len() >= 2, "{version}: {rows:?}");
    for row in rows {
        for (at, column) in row.columns_ref().iter().enumerate() {
            println!("{version}: {} {:?} {:?}", column.name_str(), column.column_type(), row.as_ref(at));
        }
    }
}

/// What else the server keeps of the statement that it ended. Nothing depends on it, so it's only printed.
async fn left_by_the_ended_one(admin: &mut Conn, version: &str) {
    let failed = "SELECT CONCAT(COUNT_STAR, ' run and ', SUM_ERRORS, ' failed')
        FROM performance_schema.events_statements_summary_by_digest WHERE DIGEST_TEXT LIKE '%takes_too_long%'";
    let logged = "SELECT CONCAT_WS(' ', PRIO, ERROR_CODE, DATA) FROM performance_schema.error_log
        WHERE DATA LIKE '%Aborted%' ORDER BY LOGGED DESC LIMIT 1";
    for (what, sql) in [
        ("the statistics of its statement", failed),
        ("the error log", logged),
        ("log_error_verbosity", "SELECT CAST(@@GLOBAL.log_error_verbosity AS CHAR)"),
        ("log_warnings", "SELECT CAST(@@GLOBAL.log_warnings AS CHAR)"),
    ] {
        match admin.query_first::<String, _>(sql).await {
            Ok(said) => println!("{version}: {what}: {said:?}"),
            Err(error) => println!("{version}: {what}: {error}"),
        }
    }
}

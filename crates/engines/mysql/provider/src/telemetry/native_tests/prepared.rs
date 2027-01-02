//! What a client prepared. MySQL 9.7 counts it among the statements, with a word in front, and the releases before it and
//! MariaDB count nothing of it. Culprit prepares its own reads with values too.
use super::*;
use culprit_model::{
    SourceState,
    coverage::{PreparedRuns, SourcePart},
    snapshot_options::SnapshotOptions,
};
use culprit_protocol::CollectionStop;
use mysql_async::prelude::Queryable;

const DATABASE: &str = "culprit_prepared";
/// These columns are no words of the servers, so each of them writes them alike.
const READ: &str = "SELECT `customer` FROM `orders` WHERE `order_no` = ?";
const WRITE: &str = "UPDATE `orders` SET `customer` = ? WHERE `order_no` = ?";
const TYPED: &str = "DELETE FROM `orders` WHERE `order_no` = ?";

/// The server's own schemas. Of all the sessions in this database, only Culprit's read them.
fn is_own(text: &str) -> bool {
    ["performance_schema", "information_schema"].iter().any(|schema| text.to_ascii_lowercase().contains(schema))
}

async fn scan(provider: &crate::MysqlProvider) -> Vec<culprit_model::workload::QueryStat> {
    let acquired = provider
        .acquire("prepared", &SnapshotOptions::default(), |_, _| unreachable!("no failures are asked for"))
        .await
        .unwrap();
    acquired.into_parts().0.into_fields().workload.unwrap().queries
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_statement_that_a_client_prepared_counts_as_the_statement_it_is() {
    let mut admin = fixture().connector.connect_unconfigured().await.unwrap();
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let counted = is_mysql_since(&version, [9, 7, 0]);
    let log: (u8, String, f64) = admin
        .query_first("SELECT @@GLOBAL.slow_query_log, @@GLOBAL.log_output, @@GLOBAL.long_query_time")
        .await
        .unwrap()
        .unwrap();
    for sql in [
        format!("DROP DATABASE IF EXISTS {DATABASE}"),
        format!("CREATE DATABASE {DATABASE}"),
        format!("USE {DATABASE}"),
        "CREATE TABLE orders(order_no INT PRIMARY KEY, customer VARCHAR(20))".into(),
        "INSERT INTO orders VALUES (1,'a'),(2,'b'),(3,'c'),(9,'d')".into(),
        "CREATE PROCEDURE prepared_call() SELECT 1".into(),
        "SET GLOBAL log_output='TABLE'".into(),
        "SET GLOBAL slow_query_log=ON".into(),
        "SET GLOBAL long_query_time=0".into(),
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    let mut client = fixture().connector.connect_unconfigured().await.unwrap();
    client.query_drop(format!("USE {DATABASE}")).await.unwrap();
    let _: Option<String> = client.query_first("SELECT customer FROM orders WHERE order_no=1").await.unwrap();
    for id in [1, 2, 9] {
        let customer: Option<String> =
            client.exec_first("SELECT customer FROM orders WHERE order_no=?", (id,)).await.unwrap();
        assert!(customer.is_some());
    }
    client.exec_drop("UPDATE orders SET customer=? WHERE order_no=?", ("d", 2)).await.unwrap();
    client.exec_drop("CALL prepared_call()", ()).await.unwrap();
    for sql in ["PREPARE typed FROM 'DELETE FROM orders WHERE order_no=?'", "SET @id=3", "EXECUTE typed USING @id"] {
        client.query_drop(sql).await.unwrap();
    }
    client.disconnect().await.unwrap();

    let provider =
        crate::MysqlProvider::new(&ConnectionSpec { database: Some(DATABASE.into()), ..fixture_spec() }).unwrap();
    // The second scan also finds what the first one left.
    scan(&provider).await;
    let queries = scan(&provider).await;
    capture(&provider, MysqlSnapshotKind::StatementCounters).await;
    let (_, _, definitions) = capture(&provider, MysqlSnapshotKind::StatementDefinitions).await;
    for sql in [
        format!("SET GLOBAL slow_query_log={}", log.0),
        format!("SET GLOBAL log_output='{}'", log.1),
        format!("SET GLOBAL long_query_time={}", log.2),
        format!("DROP DATABASE {DATABASE}"),
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    admin.disconnect().await.unwrap();

    let texts: Vec<_> = queries.iter().map(|query| (query.text.trim_end(), query.executions)).collect();
    let runs = |text: &str| {
        let mut runs: Vec<_> = texts.iter().filter(|(of, _)| *of == text).map(|(_, runs)| *runs).collect();
        runs.sort_by(f64::total_cmp);
        runs
    };
    // The text that was sent as it is has a digest of its own.
    assert_eq!(runs(READ), if counted { vec![1.0, 3.0] } else { vec![1.0] }, "{version}: {texts:?}");
    for (text, known) in [(WRITE, counted), ("CALL `prepared_call` ( )", counted), (TYPED, counted)] {
        assert_eq!(runs(text).len(), usize::from(known), "{version}, {text}: {texts:?}");
    }
    let by_its_name = texts.iter().any(|(text, _)| text.starts_with("EXECUTE `typed`"));
    assert_eq!(by_its_name, !counted, "{version}: {texts:?}");
    assert!(!texts.iter().any(|(text, _)| is_own(text)), "{version}: {texts:?}");
    for read in queries.iter().filter(|query| query.text.trim_end() == READ) {
        assert!(read.plan.is_some(), "{version}: the slow log has its values, and {} runs", read.executions);
    }

    let definitions: Vec<_> = definitions
        .iter()
        .filter_map(|record| match &record.record {
            MysqlSnapshotRow::StatementDefinition(definition) => definition.sql.whole_text().map(str::trim_end),
            _ => None,
        })
        .collect();
    assert_eq!(definitions.iter().filter(|text| **text == READ).count(), 1 + usize::from(counted), "{definitions:?}");
    assert!(!definitions.iter().any(|text| text.starts_with("EXECUTE SELECT")), "{version}: {definitions:?}");
}

const APPLICATION: &str = "culprit_prepares";

/// What the server says about its runs without a digest. None if all of them have one.
async fn without_a_digest(provider: &crate::MysqlProvider) -> Option<PreparedRuns> {
    let (_, read, _) = capture(provider, MysqlSnapshotKind::StatementCounters).await;
    let [SnapshotScope::Available { part, .. }] = read.scopes.as_slice() else { panic!("the counters weren't read") };
    match part {
        Some(SourcePart::WithoutPrepared { runs, .. }) => Some((**runs).clone()),
        _ => None,
    }
}

/// The application has a login of its own, because Culprit doesn't count what its own login prepared.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn what_a_client_prepared_is_missing_only_where_the_server_has_no_digest_for_it() {
    let mut admin = fixture().connector.connect_unconfigured().await.unwrap();
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let has_digests = is_mysql_since(&version, [9, 7, 0]);
    for sql in [
        format!("DROP USER IF EXISTS '{APPLICATION}'@'%'"),
        format!("CREATE USER '{APPLICATION}'@'%' IDENTIFIED BY '{APPLICATION}'"),
        // Another test can have emptied one of them.
        "TRUNCATE TABLE performance_schema.events_statements_summary_global_by_event_name".into(),
        "TRUNCATE TABLE performance_schema.events_statements_summary_by_digest".into(),
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    let provider = fixture();
    let missing = async || without_a_digest(&provider).await.map_or(0, |missing| missing.runs);
    let before = missing().await;
    let _: Option<u8> = admin.exec_first("SELECT ?", (1,)).await.unwrap();
    assert_eq!(missing().await, before, "{version}: Culprit's login has prepared all of these");

    let application =
        ConnectionSpec { user: Some(APPLICATION.into()), password: Some(APPLICATION.into()), ..fixture_spec() };
    let application = crate::MysqlProvider::new(&ConnectionSpec { database: None, ..application }).unwrap();
    let mut client = application.connector.connect_unconfigured().await.unwrap();
    for _ in 0..30 {
        let _: Option<(u8, u8)> = client.exec_first("SELECT ?, SLEEP(0.01)", (1,)).await.unwrap();
    }
    let expected = if has_digests { 0 } else { before + 30 };
    assert_eq!(missing().await, expected, "{version}");

    let acquired = provider
        .acquire("prepared", &SnapshotOptions::default(), |_, _| unreachable!("no failures are asked for"))
        .await
        .unwrap();
    client.disconnect().await.unwrap();
    admin.query_drop(format!("DROP USER '{APPLICATION}'@'%'")).await.unwrap();
    admin.disconnect().await.unwrap();
    let scan = acquired.into_parts().0.into_fields();
    let statements = scan.sources.iter().find(|source| source.source.as_str() == "workload").unwrap();
    let reason = statements.reason_text().unwrap_or_default();
    let beside = scan.workload.as_ref().and_then(|workload| workload.untracked_time_ms).unwrap_or(0.0);
    if has_digests {
        // The client chose no database, so the list of this one can be empty.
        assert!(statements.state != SourceState::Partial && reason.is_empty(), "{version}: {reason}");
        assert!(beside < 300.0, "{version}: {beside} ms");
    } else {
        assert_eq!(statements.state, SourceState::Partial, "{version}");
        assert!(reason.starts_with("Clients ran prepared statements "), "{version}: {reason}");
        assert!(beside >= 300.0, "{version}: {beside} ms, and nobody has emptied one of the two tables");
    }
}

/// Values that only the application knows. Neither may be in an answer or in an error.
const NAME: &str = "Canary O'Smith";
const NUMBER: i32 = 47_114_711;

/// A session with what it prepares and runs next, and the values.
async fn runs(
    provider: &crate::MysqlProvider,
    sql: impl Into<String>,
    values: Vec<mysql_async::Value>,
) -> (u32, tokio::task::JoinHandle<()>) {
    let mut session = LockScene::connect(provider).await;
    session.query_drop("SET SESSION innodb_lock_wait_timeout=120").await.unwrap();
    let id = session.id();
    let sql = sql.into();
    let running = tokio::spawn(async move {
        let ended =
            if values.is_empty() { session.query_drop(sql).await } else { session.exec_drop(sql, values).await };
        ended.unwrap_or_default()
    });
    (id, running)
}

fn has_no_value(answer: serde_json::Result<String>, of: &str) {
    let answer = answer.unwrap();
    for value in ["Canary", "Smith", "47114711"] {
        assert!(!answer.contains(value), "{of}: {value} is in the answer");
    }
}

/// Before MySQL 9.7 and on MariaDB, the server has no text with a statement that a client prepared. The list of sessions has
/// it while the statement runs, on MySQL with the values.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_chain_shows_what_clients_prepared_and_none_of_their_values() {
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let keeps_texts = is_mysql_since(&version, [9, 7, 0]);
    let cuts_texts = !version.contains("MariaDB") && !keeps_texts;
    for sql in [
        "DROP TABLE IF EXISTS prepared_chain",
        "CREATE TABLE prepared_chain(id INT PRIMARY KEY, name VARCHAR(4000), number INT, image BLOB)",
        "INSERT INTO prepared_chain VALUES (1,'',0,''),(2,'',0,'')",
        "DROP PROCEDURE IF EXISTS prepared_inside",
        "CREATE PROCEDURE prepared_inside(IN new INT) UPDATE prepared_chain SET number=new WHERE id=1",
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    let mut holder = LockScene::connect(&provider).await;
    let holds = holder.id();
    holder.query_drop("BEGIN").await.unwrap();
    holder.query_drop("SELECT 'an older statement'").await.unwrap();
    holder.exec_drop("UPDATE prepared_chain SET name=?, number=? WHERE id=1", (NAME, NUMBER)).await.unwrap();

    let of = |answer: &BlockingCapture, id: u32| {
        answer.frame.rows.iter().find(|row| row.key.session.id == id.to_string()).expect("both sessions").clone()
    };
    let text = |text: &DefinitionPayload| match text {
        DefinitionPayload::Available { text, .. } => Ok(text.clone()),
        DefinitionPayload::Unavailable { reason } => Err(*reason),
    };
    // The one that holds the row has run its statement. Only MySQL 9.7 still has the text.
    let update = "UPDATE prepared_chain SET name=?, number=? WHERE id=1";
    let (waits, waiting) = runs(&provider, update, vec![NAME.into(), NUMBER.into()]).await;
    let answer = LockScene::asked(&provider, &waits.to_string()).await.unwrap();
    has_no_value(serde_json::to_string(&answer.frame.rows), &version);
    assert!(answer.missing.is_empty(), "{version}: {:?}", answer.missing);
    let statement = text(&of(&answer, waits).statement).unwrap();
    assert!(statement.replace('`', "").starts_with("UPDATE prepared_chain SET name"), "{version}: {statement}");
    let Some(PreviousRequest::Statement { text: last }) = of(&answer, holds).previous else { panic!("it's idle") };
    match text(&last) {
        Ok(last) => assert!(keeps_texts && last.contains("prepared_chain"), "{version}: {last}"),
        Err(reason) => assert!(!keeps_texts && reason == PayloadUnavailable::Missing, "{version}: {reason:?}"),
    }
    let live = provider.live().await.unwrap();
    let shown = live.sessions.iter().find(|row| row.id == holds.to_string()).expect("it has a transaction open");
    assert!(!shown.sql.as_deref().is_some_and(|sql| sql.contains("older")), "{version}: {:?}", shown.sql);

    // It goes on with another one, and still holds the row.
    let working = tokio::spawn(async move {
        let _: Option<(u8, String)> = holder.exec_first("SELECT SLEEP(?), ?", (300, NAME)).await.unwrap_or_default();
    });
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let answer = LockScene::asked(&provider, &waits.to_string()).await.unwrap();
    has_no_value(serde_json::to_string(&answer.frame.rows), &version);
    let statement = text(&of(&answer, holds).statement).unwrap();
    assert!(statement.starts_with("SELECT ") && statement.contains("SLEEP"), "{version}: {statement}");

    let (frame, _) = activity(&provider).await;
    let asked = frame.rows.iter().find(|row| row.key.session.id == waits.to_string()).expect("it still waits");
    let origin = || question(&frame, asked).origin().into_owned();
    let collected = |budget: CollectionBudget| {
        let mut reader = frozen_reader(&provider, CaptureSelection::CurrentRequestWork(Box::new(origin())), &budget);
        async move {
            let answer = reader.observe().await;
            if answer.is_ok() {
                reader.verify().await.unwrap();
            }
            let _ = reader.close().await;
            answer
        }
    };
    let FrozenCapture::CurrentRequest(work) = collected(CollectionBudget::default()).await.unwrap() else {
        panic!("the work of a request")
    };
    has_no_value(serde_json::to_string(&work.observations), &version);
    let [point] = work.observations.as_slice() else { panic!("{version}: it still waits") };
    assert!(text(&point.statement).unwrap().contains("prepared_chain"), "{version}");
    // With a little more room each time, the answer with the statement is the last one that has too little.
    let mut refused = 0;
    for page_bytes in (1..).map(|step| step * 200) {
        let Err(error) = collected(CollectionBudget { page_bytes, ..CollectionBudget::default() }).await else { break };
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::ByteLimit, "{version}: {error:?}");
        assert!(!format!("{error:?} {error}").contains("Canary"), "{version}: {error:?}");
        refused += 1;
    }
    assert!(refused > 0, "{version}");

    // A procedure runs a statement of its own, which the client didn't send.
    let (calls, calling) = runs(&provider, "CALL prepared_inside(?)", vec![NUMBER.into()]).await;
    let answer = LockScene::asked(&provider, &calls.to_string()).await.unwrap();
    has_no_value(serde_json::to_string(&answer.frame.rows), &version);
    match text(&of(&answer, calls).statement) {
        Ok(call) => assert!(keeps_texts && call.starts_with("CALL "), "{version}: {call}"),
        Err(reason) => assert!(!keeps_texts && reason == PayloadUnavailable::NotCollected, "{version}: {reason:?}"),
    }

    let (mut sessions, mut running) = (vec![holds, waits, calls], vec![working, waiting, calling]);
    // The bytes of an image are no letters, and the name comes after it. While such a statement runs, MySQL 9.7 refuses its
    // list of transactions, and the poll with it. Once Culprit asks for them in another way there, 9.7 has this step too.
    if !keeps_texts {
        let sql = "UPDATE prepared_chain SET image=?, name=? WHERE id=1";
        let image = mysql_async::Value::Bytes(b"Canary \xff\xfe'\\ Canary".to_vec());
        let (paints, painting) = runs(&provider, sql, vec![image, NAME.into()]).await;
        let answer = LockScene::asked(&provider, &paints.to_string()).await.unwrap();
        has_no_value(serde_json::to_string(&answer.frame.rows), &version);
        let shown = text(&of(&answer, paints).statement).unwrap();
        assert!(shown.starts_with("UPDATE prepared_chain SET image="), "{version}: {shown}");
        sessions.push(paints);
        running.push(painting);
    }

    // A list and an event only have room for the beginning of a long text, which can end within a value.
    let long = format!("{}{NAME}", "a".repeat(990));
    let (writes, writing) = runs(&provider, update, vec![long.into(), NUMBER.into()]).await;
    let same = "AND number<47114711 ".repeat(100);
    let as_text = format!("UPDATE prepared_chain SET name='Canary', number={NUMBER} WHERE id=1 {same}");
    let (sends, sending) = runs(&provider, as_text, vec![]).await;
    for (session, is_cut) in [(writes, cuts_texts), (sends, true)] {
        let answer = LockScene::asked(&provider, &session.to_string()).await.unwrap();
        has_no_value(serde_json::to_string(&answer.frame.rows), &version);
        let statement = of(&answer, session).statement;
        let shown = text(&statement).unwrap();
        assert!(shown.starts_with("UPDATE ") && shown.contains("prepared_chain"), "{version}: {shown}");
        assert_eq!(statement.is_cut(), is_cut, "{version}: {shown}");
    }

    sessions.extend([writes, sends]);
    running.extend([writing, sending]);
    for session in sessions {
        let _ = admin.query_drop(format!("KILL {session}")).await;
    }
    for statement in running {
        statement.await.unwrap();
    }
    for sql in ["DROP PROCEDURE prepared_inside", "DROP TABLE prepared_chain"] {
        admin.query_drop(sql).await.unwrap();
    }
    admin.disconnect().await.unwrap();
}

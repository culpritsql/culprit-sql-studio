//! The server gives the memory of an ended session to a new one. Until the new one sends something, its last statement and
//! its last transaction still stand there. None of that may be told about the new session.
use super::*;
use crate::{connect::Scope, native::activity::test_support::participants_query, read::QueryRead, rows::Value};
use culprit_mysql_knowledge::lock_capture::last_statements_sqls;
use mysql_async::{Conn, OptsBuilder, prelude::Queryable};

/// The server has room for 256 sessions in each of its pages, and uses each place once before it uses one again.
const ENDED: usize = 600;
const NEW: usize = 20;

/// What the server finds for the new sessions by their threads. MySQL 8 has to look each one up, as it does for a read.
/// If it compares the numbers of the threads instead, it finds nothing, because the row has that of the ended session.
async fn found(admin: &mut Conn, events: &str, threads: &str, looks_up: bool) -> u64 {
    let way = if looks_up { "FORCE INDEX (PRIMARY)" } else { "" };
    let sql = format!(
        "SELECT COUNT(e.EVENT_NAME) FROM performance_schema.threads t STRAIGHT_JOIN performance_schema.{events} e {way}
            ON e.THREAD_ID=t.THREAD_ID WHERE t.PROCESSLIST_ID IN ({threads})"
    );
    admin.query_first(sql).await.unwrap().unwrap()
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn nothing_that_an_ended_session_left_behind_is_told_about_a_new_one() {
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let keeps_indexes = is_mysql_since(&version, [8, 0, 0]);
    let listed = LockScene::list_locks(&mut admin, true).await;
    for sql in ["DROP TABLE IF EXISTS culprit_left_behind", "CREATE TABLE culprit_left_behind(id INT PRIMARY KEY)"] {
        admin.query_drop(sql).await.unwrap();
    }
    for _ in 0..ENDED {
        let mut session = LockScene::connect(&provider).await;
        for sql in ["BEGIN", "SELECT id FROM culprit_left_behind", "COMMIT"] {
            session.query_drop(sql).await.unwrap();
        }
        session.disconnect().await.unwrap();
    }

    // They choose their database with the login, because a poll has only the sessions of one. A statement would end what
    // the old session left behind.
    let silently = OptsBuilder::from_opts(admin.opts().clone()).db_name(Some("culprit_smoke"));
    let mut silent = Vec::new();
    for _ in 0..NEW {
        silent.push(Conn::new(silently.clone()).await.unwrap());
    }
    let ids: Vec<u64> = silent.iter().map(|session| session.id().into()).collect();
    let list = ids.iter().map(u64::to_string).collect::<Vec<_>>().join(",");
    let left = found(&mut admin, "events_statements_current", &list, keeps_indexes).await;
    assert_eq!(left > 0, keeps_indexes, "{version}: {left} of {NEW}");
    for sql in last_statements_sqls() {
        let texts: Vec<(u64, u32, u64, String)> = admin.query(sql).await.unwrap();
        assert!(!texts.iter().any(|(id, ..)| ids.contains(id)), "{texts:?}");
    }
    let mut reader = ReadSession::new(provider.connector.clone(), CollectionBudget::default(), Scope::Server);
    let sql = participants_query(NEW, provider.connector.flavor(), &version);
    let rows = reader.read(&sql, ids.iter().copied().map(Value::UInt).collect(), NEW + 1).await.unwrap();
    assert_eq!(rows.len(), NEW);
    for row in &rows {
        let session = crate::native::activity::decode(row, "culprit_smoke", true).unwrap().unwrap();
        assert_eq!((session.query_hash, session.last_request_age_ms), (None, None), "{version}");
    }
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);

    // The first thing that each of the new ones does is to wait for the table.
    let mut holder = LockScene::connect(&provider).await;
    holder.query_drop("LOCK TABLES culprit_left_behind WRITE").await.unwrap();
    let mut waiting = Vec::new();
    for mut session in silent {
        waiting.push(tokio::spawn(async move {
            session.query_drop("SELECT id FROM culprit_left_behind").await.unwrap();
            session.disconnect().await.unwrap();
        }));
    }
    let answer = LockScene::asked(&provider, &ids[NEW - 1].to_string()).await;
    let left = found(&mut admin, "events_transactions_current", &list, keeps_indexes).await;
    let holds = holder.id().to_string();
    holder.disconnect().await.unwrap();
    for session in waiting {
        session.await.unwrap();
    }
    admin.query_drop("DROP TABLE culprit_left_behind").await.unwrap();
    LockScene::list_locks(&mut admin, listed).await;
    admin.disconnect().await.unwrap();
    assert_eq!(left > 0, keeps_indexes, "{version}: {left} of {NEW}");
    let answer = answer.unwrap();
    assert_eq!((answer.closure.status, answer.missing.as_slice()), (BlockingClosureStatus::Observed, [].as_slice()));
    assert!(answer.frame.rows.iter().any(|row| row.key.session.id == holds), "{version}: nobody names the holder");
}

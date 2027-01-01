//! A row is let go while Culprit asks who has it, and the statement that waited for it goes on.
//!
//! MySQL 8 lists the locks as they are now. The other servers have only InnoDB's copy, which the second look has to outlive.
use super::*;
use crate::read::QueryRead;
use culprit_model::identity::BlockingRequestState;
use culprit_mysql_knowledge::reads::{
    capture::blocking,
    innodb_copy::{RENEWED_AFTER, is_read_by},
    session::Value,
};
use mysql_async::prelude::Queryable;
use std::time::{Duration, Instant};

/// Lets the row go right before Culprit looks for the second time. The session stays: if it were gone, the chain would be
/// incomplete for that reason, also with a second look at the old copy.
struct LetsGo {
    question: ReadSession,
    holder: mysql_async::Conn,
    /// When it asked for InnoDB's copy the last time.
    last_asked: Option<Instant>,
    /// How often it has asked who has the row.
    looks: u32,
    /// How often it has waited for a new copy.
    pauses: u32,
}

impl QueryRead for LetsGo {
    fn connection_generation(&self) -> Option<u64> {
        self.question.connection_generation()
    }
    async fn read(&mut self, sql: &str, parameters: Vec<Value>, row_limit: usize) -> Result<Vec<Rec>> {
        if sql.contains("AS requesting_transaction_id") {
            self.looks += 1;
            if self.looks == 2 {
                self.holder.query_drop("ROLLBACK").await.unwrap();
            }
        }
        if is_read_by(sql) {
            self.last_asked = Some(Instant::now());
        }
        self.question.read(sql, parameters, row_limit).await
    }
    async fn explain(&mut self, _: &str) -> Result<Option<Rec>> {
        unreachable!("a question about a lock explains nothing")
    }
    fn queries_left(&self) -> u32 {
        self.question.queries_left()
    }
    async fn until_innodb_looks_again(&mut self) -> Result<bool> {
        let is_renewed = self.question.until_innodb_looks_again().await?;
        let quiet = self.last_asked.expect("it has looked before").elapsed();
        self.pauses += 1;
        assert!(is_renewed && quiet >= RENEWED_AFTER, "{is_renewed} after {quiet:?}");
        Ok(is_renewed)
    }
}

/// What a poll says about each session, and whether it is complete.
fn shown(frame: &ActivityFrame<MysqlActivityPoint>) -> String {
    let rows: Vec<_> = frame
        .rows
        .iter()
        .map(|row| format!("{} ({}, waits for a lock: {:?})", row.key.session.id, row.state, row.waiting_on_lock))
        .collect();
    let coverage = &frame.snapshot.coverage;
    format!("{} of {} sessions, {coverage:?}: {rows:?}", rows.len(), frame.snapshot.native_rows)
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_row_that_is_let_go_between_the_two_looks_leaves_the_chain_incomplete() {
    const ROW: &str = "SELECT id FROM culprit_second_look WHERE id=1 FOR UPDATE";
    // The server sleeps only when it has the row.
    const WAITS: &str = "SELECT SLEEP(3) FROM culprit_second_look WHERE id=1 FOR UPDATE";
    let provider = fixture();
    let mut holder = LockScene::connect(&provider).await;
    for sql in [
        "DROP TABLE IF EXISTS culprit_second_look",
        "CREATE TABLE culprit_second_look(id INT PRIMARY KEY)",
        "INSERT INTO culprit_second_look VALUES (1)",
        "BEGIN",
        ROW,
    ] {
        holder.query_drop(sql).await.unwrap();
    }
    let holder_id = holder.id().to_string();
    let version: String = holder.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let mut waiter = LockScene::connect(&provider).await;
    let waiter_id = waiter.id().to_string();
    let waiting = tokio::spawn(async move {
        waiter.query_drop(WAITS).await.unwrap();
        waiter.query_drop("DROP TABLE culprit_second_look").await.unwrap();
        waiter.disconnect().await.unwrap();
    });
    // The session gives up on the row after 50 seconds, so a poll that hasn't shown it long before that never will.
    let latest = Instant::now() + Duration::from_secs(20);
    let request = loop {
        let (frame, _) = activity(&provider).await;
        let waits = |row: &&MysqlActivityPoint| row.key.session.id == waiter_id && row.waiting_on_lock == Some(true);
        if let Some(asked) = frame.rows.iter().find(waits) {
            break question(&frame, asked);
        }
        assert!(Instant::now() < latest, "session {waiter_id} waits for a row, and the poll shows {}", shown(&frame));
        tokio::time::sleep(Duration::from_millis(150)).await;
    };
    let budget = bounded_budget(&CollectionBudget::default());
    let question = ReadSession::new(provider.connector.clone(), budget.clone(), Scope::Server);
    let mut reader = LetsGo { question, holder, last_asked: None, looks: 0, pauses: 0 };
    let answer = blocking::capture(&mut reader, provider.connector.as_ref(), &request, &budget).await;
    assert_eq!(reader.question.close().await, SourceShutdown::Quiescent);
    waiting.await.unwrap();
    let answer = answer.unwrap();
    reader.holder.disconnect().await.unwrap();
    let has_only_the_copy = version.contains("MariaDB") || version.starts_with("5.7");
    assert_eq!((reader.looks, reader.pauses), (2, u32::from(has_only_the_copy)), "{version}");
    assert_eq!(answer.request_end, BlockingRequestState::SameStatement, "the request went on");
    assert_eq!(answer.closure.status, BlockingClosureStatus::LockEvidenceLimit);
    assert!(answer.frame.rows.iter().all(|row| row.key.session.id != holder_id), "it isn't in the way any more");
}

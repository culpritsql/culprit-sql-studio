//! Who has the row that one session waits for.
//!
//! InnoDB's list of the transactions says which session works in each of them. But it's a copy, so it can be old, and the
//! server cuts it at 16 MiB. With 1,000 sessions in the queue for one row, MySQL 8.0 left out the transaction that all of
//! them waited for. The list of the locks is always new and whole. So MySQL 8 is asked there first.
use super::{NUMBERS, ONLY_REQUESTS_IT, RowLockList, transactions};
use crate::{
    innodb_transactions::{
        gaps,
        lists::{self, InnodbLists},
    },
    reads::Flavor,
};

impl RowLockList {
    /// Who is in front of one session, with the threads and transactions of both. Bind its number.
    ///
    /// In a queue it waits for everybody ahead of it, so whoever has the lock comes first: the answer has room for only
    /// some. If nobody is in front, one row says how many wait and how many of them the list of the transactions has.
    ///
    /// Only MySQL 8 says how many are ahead. The other servers don't make the lists for more than 200 who wait, and MySQL
    /// 5.7 would have to read them twice for the count.
    pub(super) fn selected_sql(self, flavor: Flavor, lookahead: usize) -> String {
        let gaps = gaps::waits_now_and_listed(self.lists(flavor));
        match self {
            Self::PerformanceSchema => by_the_locks(&gaps, lookahead),
            Self::InnoDb => {
                let columns = format!(
                    ", r.trx_id AS requesting_transaction_id, wt.THREAD_ID AS requesting_native_thread,
       bt.THREAD_ID AS blocking_native_thread, bt.PROCESSLIST_STATE AS blocker_state, NULL AS blocking_transaction_ms,
       {ONLY_REQUESTS_IT} AS waits_too, NULL AS transactions_ahead"
                );
                let threads = "
  JOIN performance_schema.threads wt ON wt.PROCESSLIST_ID = r.trx_mysql_thread_id
  LEFT JOIN performance_schema.threads bt ON bt.PROCESSLIST_ID = b.trx_mysql_thread_id";
                let list = self.select(flavor, NUMBERS, &columns, threads);
                format!(
                    "SELECT f.*, gaps.* FROM (SELECT {gaps}) gaps
  LEFT JOIN ({list} WHERE r.trx_mysql_thread_id=? ORDER BY waits_too LIMIT {lookahead}) f ON TRUE ORDER BY f.waits_too"
                )
            }
        }
    }
}

/// The session that works in the transaction `a.trx`, 0 if none does, or `NULL` if nobody knows. `a.listed` is the one that
/// InnoDB's list has for it.
///
/// The thread beside a lock on a row can also be that of a session that waits for it. A lock on the table is only made by
/// the session that works in the transaction. If that thread is in another transaction by now, this one was prepared for a
/// two-phase commit, or it has just ended. Where the server doesn't record transactions, both lists have to name the same
/// session. A transaction with the number 0 is one that an ended session left behind in the memory of a new
/// one.
pub(super) const WHOSE: &str = "CASE WHEN a.listed=0 THEN 0 ELSE (SELECT CASE
     WHEN x.THREAD_ID IS NULL THEN IF(t.PROCESSLIST_ID=a.listed, a.listed, NULL)
     WHEN x.STATE<>'ACTIVE' OR o.EVENT_ID<x.EVENT_ID THEN NULL
     WHEN x.XA_STATE='PREPARED' THEN 0 ELSE t.PROCESSLIST_ID END
   FROM performance_schema.data_locks o STRAIGHT_JOIN performance_schema.threads t ON t.THREAD_ID=o.THREAD_ID
   LEFT JOIN performance_schema.events_transactions_current x ON x.THREAD_ID=o.THREAD_ID AND x.EVENT_ID>0
   WHERE o.ENGINE_TRANSACTION_ID=a.trx AND o.ENGINE=a.engine AND o.LOCK_TYPE='TABLE' LIMIT 1) END";

/// `mine` are the locks that the session waits for. The thread beside one of them is the one that made the entry. That's
/// another one after a page was split, because the session whose rows split it moves the locks. So the transaction has to be
/// the session's.
///
/// `owned` says whose the transactions in front are.
///
/// `everybody` has a limit, so the server makes this list once for both who read it. Without one, it would read the locks
/// again to count them.
///
/// The joins are in the order in which the server can find each row by its key. With 1,000 sessions in one queue, this took
/// 15 ms of CPU for the first and 65 ms for the last of them.
fn by_the_locks(gaps: &str, lookahead: usize) -> String {
    let transactions = transactions(InnodbLists::Cheap);
    let mine =
        InnodbLists::Cheap.select("trx_requested_lock_id, trx_id, trx_mysql_thread_id", lists::TRANSACTIONS, None);
    format!(
        "WITH me AS (SELECT PROCESSLIST_ID AS session, THREAD_ID AS thread FROM performance_schema.threads WHERE PROCESSLIST_ID=?),
 mine AS (SELECT x.trx_requested_lock_id AS lock_id, 'INNODB' AS engine, x.trx_id AS trx FROM me
   JOIN ({mine}) x ON x.trx_mysql_thread_id=me.session WHERE x.trx_requested_lock_id IS NOT NULL
  UNION SELECT w.REQUESTING_ENGINE_LOCK_ID, w.ENGINE, w.REQUESTING_ENGINE_TRANSACTION_ID FROM me
   STRAIGHT_JOIN performance_schema.data_lock_waits w ON w.REQUESTING_THREAD_ID=me.thread),
 everybody AS (SELECT STRAIGHT_JOIN r.lock_id, r.engine, r.trx AS waiter, w.BLOCKING_ENGINE_TRANSACTION_ID AS trx,
   g.LOCK_STATUS<>'GRANTED' AS waits_too, b.trx_state AS state, b.trx_mysql_thread_id AS listed
   FROM mine r JOIN me ON me.thread=(SELECT o.THREAD_ID FROM performance_schema.data_locks o
     WHERE o.ENGINE_TRANSACTION_ID=r.trx AND o.ENGINE=r.engine AND o.LOCK_TYPE='TABLE' LIMIT 1)
   JOIN performance_schema.data_lock_waits w ON w.REQUESTING_ENGINE_LOCK_ID=r.lock_id AND w.ENGINE=r.engine
   JOIN performance_schema.data_locks g ON g.ENGINE_LOCK_ID=w.BLOCKING_ENGINE_LOCK_ID AND g.ENGINE=w.ENGINE
   LEFT JOIN {transactions} b ON b.trx_id=w.BLOCKING_ENGINE_TRANSACTION_ID LIMIT 100000),
 ahead AS (SELECT * FROM everybody ORDER BY waits_too LIMIT {lookahead}),
 owned AS (SELECT a.*, {WHOSE} AS session
   FROM ahead a LIMIT {lookahead})
SELECT me.session, f.session AS blocking, f.trx AS blocking_transaction_id, f.state AS blocking_transaction_state,
  l.LOCK_MODE AS mode, l.LOCK_TYPE AS resource, CONCAT(l.OBJECT_SCHEMA, '.', l.OBJECT_NAME) AS object, l.INDEX_NAME AS index_name,
  l.ENGINE_LOCK_ID AS native_lock_id, l.ENGINE AS native_engine, f.waiter AS requesting_transaction_id,
  me.thread AS requesting_native_thread, bt.THREAD_ID AS blocking_native_thread, bt.PROCESSLIST_STATE AS blocker_state,
  (SELECT x.TIMER_WAIT DIV 1000000000 FROM performance_schema.events_transactions_current x
    WHERE x.THREAD_ID=bt.THREAD_ID AND x.EVENT_ID>0 AND x.STATE='ACTIVE') AS blocking_transaction_ms, f.waits_too,
  (SELECT COUNT(DISTINCT e.trx) FROM everybody e) AS transactions_ahead, gaps.*
 FROM (SELECT {gaps}) gaps
 LEFT JOIN (owned f JOIN me JOIN performance_schema.data_locks l ON l.ENGINE_LOCK_ID=f.lock_id AND l.ENGINE=f.engine
  LEFT JOIN performance_schema.threads bt ON bt.PROCESSLIST_ID=f.session) ON TRUE
 ORDER BY f.waits_too"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each server's statement has every column that the answer is read from. A test with rows of its own can't show that.
    #[test]
    fn both_statements_name_every_column_that_is_read() {
        for (list, flavor) in [(RowLockList::PerformanceSchema, Flavor::Mysql), (RowLockList::InnoDb, Flavor::Mariadb)]
        {
            let sql = list.selected_sql(flavor, 3);
            let answer = sql.rsplit_once("\nSELECT me").map_or(sql.as_str(), |(_, answer)| answer);
            let is_named =
                |column: &&str| [" AS ", "."].iter().any(|before| answer.contains(&format!("{before}{column}")));
            let columns = [
                "session",
                "blocking",
                "blocking_transaction_id",
                "blocking_transaction_state",
                "blocking_transaction_ms",
                "waits_too",
                "transactions_ahead",
                "mode",
                "resource",
                "object",
                "index_name",
                "native_lock_id",
                "native_engine",
                "requesting_transaction_id",
                "requesting_native_thread",
                "blocking_native_thread",
                "blocker_state",
                "row_waits_now",
                "row_waits_listed",
            ];
            let missing: Vec<_> = columns.into_iter().filter(|column| !is_named(column)).collect();
            assert!(missing.is_empty(), "{list:?}: {missing:?}");
        }
    }

    /// Tried on MySQL 8.0 and 8.4, with every kind of transaction, a page that others split, and a list that the server cut.
    #[test]
    fn the_thread_beside_a_lock_on_a_row_names_nobody() {
        let sql = by_the_locks("1 AS row_waits_now,1 AS row_waits_listed", 3);
        let tables = "AND o.LOCK_TYPE='TABLE' LIMIT 1)";
        assert_eq!(sql.matches("performance_schema.data_locks o").count(), 2);
        assert_eq!(sql.matches(tables).count(), 2, "both sides are found by their lock on the table");
        let waiter = "JOIN me ON me.thread=(SELECT o.THREAD_ID FROM performance_schema.data_locks o";
        assert!(sql.contains(waiter), "an entry that a split page moved belongs to somebody else");
        for (rule, why) in [
            ("WHEN x.STATE<>'ACTIVE' OR o.EVENT_ID<x.EVENT_ID THEN NULL", "the session works in another transaction"),
            ("WHEN x.XA_STATE='PREPARED' THEN 0", "the session is idle, and no longer in this transaction"),
            ("WHEN x.THREAD_ID IS NULL THEN IF(t.PROCESSLIST_ID=a.listed, a.listed, NULL)", "nothing was recorded"),
        ] {
            assert!(sql.contains(rule), "{why}");
        }
        assert!(!sql.contains("BLOCKING_THREAD_ID"));
    }
}

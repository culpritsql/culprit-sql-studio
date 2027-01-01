//! For whom everybody waits who waits for a row, with one row in the answer for each of them. All pairs of a long queue are
//! too many to read.
use super::{Blocker, ONLY_REQUESTS_IT, RowLockList, invalid, row_holder::WHOSE, transactions};
use crate::{
    innodb_transactions::{
        LOCK_WAIT,
        lists::{self, InnodbLists},
    },
    reads::{Flavor, NativeEvidenceRow, row_flag, row_integer},
};
use culprit_model::{
    NativeIdentity, Result,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::ActivityWaitOwner;
use std::collections::BTreeMap;

/// MySQL 8 is asked for whom so many wait. Everybody else who waits for the same is in the answer as well, so the first
/// number is enough unless there are more queues than that. The second one is for those who are left.
///
/// With 100 waiting in two queues it took MySQL 8.4 5 ms, and with 1,000 0.2 s. All pairs of 1,000 took 2 to 3 s.
const ASKED: [usize; 2] = [10, 50];
/// The other servers put the whole list together for any answer.
const EVERYBODY: [usize; 1] = [0];

/// More than a poll or the live view can show, with several in front of each.
pub(crate) const MAX_ROWS: usize = 5_000;

/// So many of those who are in front of one session are named. More of them only share a lock.
pub(crate) const MAX_AHEAD: usize = 16;

/// Somebody in front of a session that waits for a lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AheadOf {
    /// `None` if the server doesn't say who it is.
    pub blocker: Option<Blocker>,
    /// Tells two sessions apart that had the same number.
    pub thread: Option<u64>,
    /// It doesn't have the lock yet, and its request comes first.
    pub waits_too: bool,
    /// What the lock is on. For a row it's the place or the lock, by the server's name for it.
    pub place: Option<NativeIdentity>,
    pub kind: Option<String>,
    pub object: Option<String>,
    pub index: Option<String>,
}

impl AheadOf {
    pub fn owner(&self) -> Option<ActivityWaitOwner> {
        self.blocker.map(|blocker| blocker.owner(self.thread))
    }

    /// Whoever waits for the same place belongs together, also if nobody knows who has it.
    pub fn resource(&self) -> Option<ObservedWaitResource> {
        self.place.clone().map(waits_for)
    }
}

pub(crate) fn row_place(place: String) -> NativeIdentity {
    NativeIdentity::new(place).qualified("engine", "INNODB".to_owned())
}

pub(crate) fn waits_for(place: NativeIdentity) -> ObservedWaitResource {
    ObservedWaitResource { kind: WaitResourceKind::DataLock, native: place }
}

/// Whoever has the lock. Those who only come first are in front as well, but they wait for the same ones, so they count
/// only if nobody has it.
pub(crate) fn who_counts(ahead: &[AheadOf]) -> Vec<&AheadOf> {
    let have_it: Vec<_> = ahead.iter().filter(|one| !one.waits_too).collect();
    if have_it.is_empty() { ahead.iter().collect() } else { have_it }
}

/// Everybody who waits for a row on MySQL 8, from whoever waited longest on.
pub(crate) fn waiting_sql() -> String {
    let columns = "trx_id AS waiter, trx_mysql_thread_id AS session";
    let waits = format!("trx_state='{LOCK_WAIT}' AND trx_mysql_thread_id>0");
    let list = InnodbLists::Cheap.select(columns, lists::TRANSACTIONS, Some(&waits));
    format!("/* culprit */ {list} ORDER BY trx_wait_started, trx_id LIMIT {MAX_ROWS}")
}

/// The sessions of transactions that [`waiting_sql`] leaves out. InnoDB's list ends at 16 MiB: with 1,000 waiting for one row,
/// MySQL 8.0 had only 364 of them there. The thread beside the lock that they wait for can be somebody else's, so the one
/// beside their lock on the table says whose they are. Bind the numbers as one JSON list.
pub(crate) fn sessions_sql() -> String {
    format!(
        "/* culprit */ SELECT a.trx AS waiter, {WHOSE} AS session FROM (SELECT j.trx, 'INNODB' AS engine, CAST(NULL AS UNSIGNED) AS listed
  FROM JSON_TABLE(?, '$[*]' COLUMNS(trx BIGINT UNSIGNED PATH '$')) j LIMIT {MAX_ROWS}) a LIMIT {MAX_ROWS}"
    )
}

impl RowLockList {
    /// How many are asked about at once, one statement after the other until everybody has an answer.
    pub(crate) fn rounds(self) -> &'static [usize] {
        match self {
            Self::PerformanceSchema => &ASKED,
            Self::InnoDb => &EVERYBODY,
        }
    }

    /// Who has what they wait for, with a row for each of them. If somebody waits only for others who wait too, the answer
    /// has one of those. Whoever has it comes first, so that a limit takes away the others. MySQL 8 names whoever waits by
    /// the transaction, and the others by the number of the session. Bind the transactions of those who are `asked` about.
    pub(crate) fn queues_sql(self, flavor: Flavor, asked: usize) -> String {
        match self {
            Self::PerformanceSchema => behind_the_same_locks(asked),
            Self::InnoDb => everybody(flavor),
        }
    }
}

/// `held` are the locks for which the ones that are asked about wait, and `pairs` has everybody who waits for one of them.
fn behind_the_same_locks(asked: usize) -> String {
    let (asked, transactions) = (vec!["?"; asked].join(","), transactions(InnodbLists::Cheap));
    format!(
        "/* culprit */ WITH front AS (SELECT w.REQUESTING_ENGINE_TRANSACTION_ID AS waiter,
   w.BLOCKING_ENGINE_TRANSACTION_ID AS trx, w.BLOCKING_ENGINE_LOCK_ID AS lock_id, g.LOCK_STATUS<>'GRANTED' AS waits_too,
   g.LOCK_TYPE AS resource, CONCAT(g.OBJECT_SCHEMA,'.',g.OBJECT_NAME) AS object, g.INDEX_NAME AS index_name
   FROM performance_schema.data_lock_waits w
   STRAIGHT_JOIN performance_schema.data_locks g ON g.ENGINE_LOCK_ID=w.BLOCKING_ENGINE_LOCK_ID AND g.ENGINE=w.ENGINE
   WHERE w.REQUESTING_ENGINE_TRANSACTION_ID IN ({asked}) AND w.ENGINE='INNODB' ORDER BY waits_too LIMIT 2000),
 held AS (SELECT DISTINCT trx, lock_id, resource, object, index_name FROM front WHERE NOT waits_too LIMIT 64),
 pairs AS (SELECT w.REQUESTING_ENGINE_TRANSACTION_ID AS waiter, h.trx, 0 AS waits_too, MIN(h.lock_id) AS place,
    MIN(h.resource) AS resource, MIN(h.object) AS object, MIN(h.index_name) AS index_name
    FROM held h STRAIGHT_JOIN performance_schema.data_lock_waits w
      ON w.BLOCKING_ENGINE_LOCK_ID=h.lock_id AND w.ENGINE='INNODB' GROUP BY w.REQUESTING_ENGINE_TRANSACTION_ID, h.trx
  UNION ALL SELECT waiter, MIN(trx), 1, MIN(lock_id), MIN(resource), MIN(object), MIN(index_name)
    FROM front WHERE waits_too GROUP BY waiter),
 owned AS (SELECT a.*, {WHOSE} AS session
   FROM (SELECT n.trx, 'INNODB' AS engine, b.trx_state AS state, b.trx_mysql_thread_id AS listed
     FROM (SELECT DISTINCT trx FROM pairs) n LEFT JOIN {transactions} b ON b.trx_id=n.trx LIMIT 1000) a LIMIT 1000)
SELECT p.waiter, o.session AS blocking, p.trx AS blocking_transaction_id, o.state AS blocking_transaction_state,
  bt.THREAD_ID AS blocking_native_thread, p.waits_too, p.place, p.resource, p.object, p.index_name
 FROM pairs p JOIN owned o ON o.trx=p.trx
 LEFT JOIN performance_schema.threads bt ON bt.PROCESSLIST_ID=o.session ORDER BY p.waits_too LIMIT {MAX_ROWS}"
    )
}

/// The server puts every waiter beside everybody ahead of it. With 180 waiting, the one with the lock is one of 180 there,
/// so the others are put together. The number 0 stands for many transactions of MariaDB that only read.
fn everybody(flavor: Flavor) -> String {
    let lists = InnodbLists::Dear(flavor);
    let transactions = transactions(lists);
    let waits = lists.select("requested_lock_id, blocking_trx_id, blocking_lock_id", lists::LOCK_WAITS, None);
    let columns = "lock_id, lock_type, lock_table, lock_index, lock_space, lock_page, lock_rec";
    let locks = lists.select(columns, lists::LOCKS, None);
    format!(
        "/* culprit */ SELECT f.waiter, b.trx_mysql_thread_id AS blocking, b.trx_id AS blocking_transaction_id,
  b.trx_state AS blocking_transaction_state, bt.THREAD_ID AS blocking_native_thread, f.waits_too,
  CONCAT_WS(':',l.lock_space,l.lock_page,l.lock_rec) AS place, l.lock_type AS resource,
  REPLACE(l.lock_table,'`','') AS object, l.lock_index AS index_name
 FROM (SELECT r.trx_mysql_thread_id AS waiter, w.requested_lock_id AS lock_id,
    {ONLY_REQUESTS_IT} AS waits_too, MIN(b.trx_id) AS trx
   FROM ({waits} LIMIT 100000) w
   JOIN {transactions} r ON r.trx_requested_lock_id=w.requested_lock_id
   LEFT JOIN {transactions} b ON b.trx_id=w.blocking_trx_id AND w.blocking_trx_id<>0
   GROUP BY r.trx_mysql_thread_id, w.requested_lock_id, {ONLY_REQUESTS_IT},
     IF({ONLY_REQUESTS_IT},0,b.trx_id) ORDER BY waits_too LIMIT {MAX_ROWS}) f
 LEFT JOIN {transactions} b ON b.trx_id=f.trx
 LEFT JOIN ({locks} LIMIT 100000) l ON l.lock_id=f.lock_id
 LEFT JOIN performance_schema.threads bt ON bt.PROCESSLIST_ID=b.trx_mysql_thread_id"
    )
}

/// By the number of whoever waits: see [`RowLockList::queues_sql`].
pub(crate) fn decode(rows: &[impl NativeEvidenceRow]) -> Result<BTreeMap<u64, Vec<AheadOf>>> {
    let mut ahead: BTreeMap<u64, Vec<AheadOf>> = BTreeMap::new();
    for row in rows {
        let thread = row.unsigned("blocking_native_thread")?;
        // Two sessions can have the same number, one after the other. Without its thread, nobody knows which one it is.
        let is_known = |blocker: &Blocker| thread.is_some() || !matches!(blocker, Blocker::Session(_));
        ahead.entry(row_integer(row, "waiter")?).or_default().push(AheadOf {
            blocker: Blocker::named_by(row)?.filter(is_known),
            thread,
            waits_too: row_flag(row, "waits_too")?,
            place: row.native_text("place")?.filter(|place| !place.is_empty()).map(row_place),
            kind: row.native_text("resource")?,
            object: row.native_text("object")?,
            index: row.native_text("index_name")?,
        });
    }
    if ahead.contains_key(&0) { Err(invalid()) } else { Ok(ahead) }
}

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod test_support {
    use super::{Flavor, RowLockList};

    /// Whether this asks for whom so many wait, on any server.
    pub(crate) fn is_the_question(sql: &str, asked: usize) -> bool {
        [
            (RowLockList::PerformanceSchema, Flavor::Mysql),
            (RowLockList::InnoDb, Flavor::Mysql),
            (RowLockList::InnoDb, Flavor::Mariadb),
        ]
        .into_iter()
        .any(|(list, flavor)| list.queues_sql(flavor, asked) == sql)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::session::{Rec, Value};
    use culprit_protocol::TransactionWaitOwner;

    const COLUMNS: [&str; 10] = [
        "waiter",
        "blocking",
        "blocking_transaction_id",
        "blocking_transaction_state",
        "blocking_native_thread",
        "waits_too",
        "place",
        "resource",
        "object",
        "index_name",
    ];

    fn answer(waiter: u64, blocking: Value, transaction: Value, thread: Value) -> Rec {
        let state = "RUNNING".into();
        let values = [waiter.into(), blocking, transaction, state, thread, 0u64.into(), "".into(), Value::Null];
        let values = values.into_iter().chain([Value::Null, Value::Null]);
        Rec::from_values(COLUMNS.into_iter().zip(values).collect())
    }

    /// Each server's statement has every column that the answer is read from. A test with rows of its own can't show that.
    #[test]
    fn both_statements_name_every_column_that_is_read() {
        for (list, flavor) in [(RowLockList::PerformanceSchema, Flavor::Mysql), (RowLockList::InnoDb, Flavor::Mariadb)]
        {
            let sql = list.queues_sql(flavor, 2);
            let begins = if list == RowLockList::InnoDb { "SELECT f.waiter" } else { "\nSELECT p.waiter" };
            let (selected, _) = sql[sql.find(begins).unwrap()..].split_once("\n FROM ").unwrap();
            let is_named = |column: &&str| {
                let ends = |rest: &str| !rest.starts_with(|next: char| next.is_alphanumeric() || next == '_');
                [" AS ", "."].iter().any(|before| {
                    let named = format!("{before}{column}");
                    selected.match_indices(&named).any(|(at, _)| ends(&selected[at + named.len()..]))
                })
            };
            let missing: Vec<_> = COLUMNS.into_iter().filter(|column| !is_named(column)).collect();
            assert!(missing.is_empty(), "{list:?}: {missing:?} in {selected}");
        }
    }

    /// Tried on MySQL 5.7 and MariaDB 10.6 and 11.8. The state of a transaction doesn't say for which row it waits, so whoever
    /// had the row and waited for another one was left out, or somebody in line was named instead.
    #[test]
    fn whoever_has_the_row_is_told_from_those_in_line_by_the_request_and_not_by_the_state() {
        let queues = RowLockList::InnoDb.queues_sql(Flavor::Mariadb, 0);
        let one = RowLockList::InnoDb.selected_sql(Flavor::Mariadb, 3);
        for sql in [queues, one] {
            assert!(sql.contains(&format!("{ONLY_REQUESTS_IT} AS waits_too")), "{sql}");
            assert!(sql.contains("SELECT requested_lock_id, blocking_trx_id, blocking_lock_id FROM"), "{sql}");
            assert!(!sql.contains("b.trx_state="), "{sql}");
        }
    }

    #[test]
    fn whoever_the_server_does_not_say_for_certain_is_nobody() {
        let nobody = || (Value::Null, Value::Null, Value::Null);
        let rows = [
            answer(1, 7u64.into(), 407u64.into(), 107u64.into()),
            // Without its thread, the number can be that of an earlier session.
            answer(1, 8u64.into(), 408u64.into(), Value::Null),
            answer(2, 0u64.into(), 409u64.into(), Value::Null),
            answer(3, nobody().0, nobody().1, nobody().2),
        ];
        let ahead = decode(&rows).unwrap();
        let owners = |waiter: u64| ahead[&waiter].iter().map(AheadOf::owner).collect::<Vec<_>>();
        let session = ActivityWaitOwner::Session { id: "7".into(), generation: Some("107".into()) };
        let prepared =
            ActivityWaitOwner::Transaction { native_id: "trx 409".into(), owner: TransactionWaitOwner::Prepared };
        assert_eq!(owners(1), [Some(session), None]);
        assert_eq!((owners(2), owners(3)), (vec![Some(prepared)], vec![None]));
        assert!(ahead[&1][0].place.is_none(), "an empty name is none");
        assert!(decode(&[answer(0, 7u64.into(), 407u64.into(), 107u64.into())]).is_err());
    }
}

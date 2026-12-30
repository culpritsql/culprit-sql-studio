//! InnoDB's open transactions, from `information_schema.INNODB_TRX`. A login without the PROCESS privilege can't read it.
//!
//! The process list calls a session that waits for a row "updating", as if it worked. Only this list says that it waits.
use culprit_model::{Counter, Result};

use crate::{reads::NativeEvidenceRow, server_clock};

pub mod gaps;
pub mod lists;
pub mod read_views;

use lists::{InnodbLists, TRANSACTIONS};

/// Joins the open transaction to a row whose column `session` has the number of its session.
///
/// While a session builds an index or a table again, InnoDB opens a second transaction for it, and the list has both. They
/// count as one that waits if either does, and that is as old as the older one. Seen on MariaDB 10.6.
///
/// The list has no index. The `LIMIT` makes the server read it once and keep it, instead of again for every session.
/// Neither server lets in more than 100,000 sessions.
pub(crate) fn join(session: &str, lists: InnodbLists) -> String {
    let columns = format!(
        "trx_mysql_thread_id, MIN(trx_id) AS trx_id,
        COALESCE(MAX(CASE WHEN trx_state='{LOCK_WAIT}' THEN trx_state END),MIN(trx_state)) AS trx_state,
        MIN(trx_started) AS trx_started, MIN(trx_wait_started) AS trx_wait_started"
    );
    let list = lists.select(&columns, TRANSACTIONS, None);
    format!(
        "LEFT JOIN ({list}
        GROUP BY trx_mysql_thread_id LIMIT 100000) trx ON trx.trx_mysql_thread_id={session}"
    )
}

/// InnoDB's own name for the state of a transaction that waits for a lock on a row, or on a table of InnoDB.
pub const LOCK_WAIT: &str = "LOCK WAIT";

/// Whether one session waits for a row: 1 or 0, and `NULL` if the list has no transaction of it or the server did without
/// the list.
pub(crate) fn waits_for_a_row_query(session: u64, lists: InnodbLists) -> String {
    let columns = format!("MAX(trx_state='{LOCK_WAIT}') AS waits");
    lists.select(&columns, TRANSACTIONS, Some(&format!("trx_mysql_thread_id={session}")))
}

pub(crate) fn columns() -> String {
    format!(
        "trx.trx_id AS transaction_id, trx.trx_state AS transaction_state, {} DIV 1000 AS transaction_ms,
        {} DIV 1000 AS row_wait_ms",
        server_clock::age("MICROSECOND", "trx.trx_started"),
        server_clock::age("MICROSECOND", "trx.trx_wait_started")
    )
}

pub(crate) fn waits_for_a_row(transaction_state: Option<&str>) -> bool {
    transaction_state.is_some_and(|state| state.eq_ignore_ascii_case(LOCK_WAIT))
}

/// The open transaction of one session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OpenTransaction {
    /// MariaDB gives a transaction that has only read the number 0, as many others.
    pub id: Option<String>,
    pub age_ms: Option<Counter>,
    pub waits_for_a_row: bool,
    pub row_wait_ms: Option<Counter>,
}

impl OpenTransaction {
    /// `None` if InnoDB lists no transaction of the session, or if the read didn't ask for it. Neither proves that there
    /// is none: a transaction that hasn't touched an InnoDB table yet isn't listed.
    pub fn from_native(row: &impl NativeEvidenceRow) -> Result<Option<Self>> {
        if !row.has_column("transaction_id") {
            return Ok(None);
        }
        let Some(id) = row.unsigned("transaction_id")? else { return Ok(None) };
        Ok(Some(Self {
            id: (id != 0).then(|| id.to_string()),
            age_ms: row.unsigned("transaction_ms")?.map(Counter::new),
            waits_for_a_row: waits_for_a_row(row.native_text("transaction_state")?.as_deref()),
            row_wait_ms: row.unsigned("row_wait_ms")?.map(Counter::new),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::session::{Rec, Value};

    fn listed(id: Value, state: &str, age: Value, wait: Value) -> Rec {
        Rec::from_values(vec![
            ("transaction_id", id),
            ("transaction_state", state.into()),
            ("transaction_ms", age),
            ("row_wait_ms", wait),
        ])
    }

    /// MariaDB reads a list of the server again for every row that it's joined to. With 3,000 open transactions, the live
    /// view took 3.5 s there.
    #[test]
    fn a_read_of_every_session_joins_no_list_of_the_server_itself() {
        use crate::{activity, lock_capture, reads::Flavor, scan::pressure};
        let statements = ["8.4.6", "5.7.44", "11.8.2-MariaDB"].into_iter().flat_map(|version| {
            let flavor = Flavor::of_version(version);
            let lists = InnodbLists::of(flavor, version);
            let poll = [true, false].map(|open| activity::instrumented_query(flavor, version, 500, open));
            let live = [true, false].map(|actions| activity::live_query(flavor, version, actions));
            let oldest = [true, false].map(|with_program| pressure::oldest_sql(lists, with_program));
            let locks = lock_capture::RowLockList::InnoDb.sql(flavor);
            let views = [true, false]
                .map(|with_application| read_views::query(lists, read_views::Asked::List { with_application }));
            poll.into_iter().chain(live).chain(oldest).chain(views).chain([pressure::sessions_sample_sql(lists), locks])
        });
        for sql in statements {
            for list in sql.split("JOIN ").skip(1) {
                assert!(list.starts_with("(SELECT "), "{list}");
                assert!(list.contains(" LIMIT 100000) "), "{list}");
            }
        }
    }

    /// A second row would list the session twice, and a poll with the same session twice is refused as a whole.
    #[test]
    fn a_session_with_two_transactions_is_joined_once() {
        let sql = join("t.PROCESSLIST_ID", InnodbLists::Cheap);
        let (columns, list) = sql.split_once("FROM information_schema.INNODB_TRX").unwrap();
        assert!(list.trim_start().starts_with("GROUP BY trx_mysql_thread_id LIMIT 100000) trx"), "{list}");
        for column in ["trx_id", "trx_started", "trx_wait_started"] {
            assert!(columns.contains(&format!("MIN({column}) AS {column}")), "{columns}");
        }
        assert!(columns.contains("MAX(CASE WHEN trx_state='LOCK WAIT' THEN trx_state END)"), "{columns}");
    }

    #[test]
    fn only_the_state_of_the_transaction_says_that_it_waits() {
        for (state, waits) in [("LOCK WAIT", true), ("lock wait", true), ("RUNNING", false), ("ROLLING BACK", false)] {
            let row = listed("421".into(), state, 90_000u64.into(), Value::Null);
            let transaction = OpenTransaction::from_native(&row).unwrap().unwrap();
            assert_eq!(transaction.waits_for_a_row, waits, "{state}");
            assert_eq!((transaction.id.as_deref(), transaction.age_ms), (Some("421"), Some(Counter::new(90_000))));
            assert!(transaction.row_wait_ms.is_none());
        }
        assert!(!waits_for_a_row(None));
    }

    #[test]
    fn a_transaction_without_a_number_of_its_own_is_still_open() {
        let row = listed("0".into(), "RUNNING", Value::Null, Value::Null);
        let transaction = OpenTransaction::from_native(&row).unwrap().unwrap();
        assert!(transaction.id.is_none() && transaction.age_ms.is_none());
    }

    #[test]
    fn no_transaction_in_the_list_and_a_list_that_was_not_read_are_both_unknown() {
        let row = listed(Value::Null, "RUNNING", Value::Null, Value::Null);
        assert!(OpenTransaction::from_native(&row).unwrap().is_none());
        assert!(OpenTransaction::from_native(&Rec::from_values(vec![])).unwrap().is_none());
    }
}

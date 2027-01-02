//! The server's own lists of its sessions and of their open transactions, while MySQL 9.7 and later refuse them.
//!
//! These servers can only make the two lists if they can show the statement of every session in the character set `utf8mb3`.
//! While anybody runs a statement with something else in it, an emoji, an image or a binary key, everybody who asks for
//! the sessions gets the error 3854, also if nobody asked for the statements. With a transaction open, the list of the
//! transactions is refused too. 8.0 and 8.4 show question marks there.
//!
//! Then the same question goes to the Performance Schema. It isn't asked first, because it knows less: a statement ends
//! after 1,024 bytes or before the first of those characters, and nobody finds out there since when a session waits for a row, how
//! many rows a transaction has locked, or that somebody waits for a client.
use super::Flavor;
use crate::innodb_transactions::{
    LOCK_WAIT, gaps,
    lists::{CLEARLY_SHORT, InnodbLists, LONG_QUEUE, TRANSACTIONS},
};
use culprit_model::{
    Error, ErrorCode, catalog_key,
    error::{DatabaseCode, DatabaseFailure, SourceRefusal},
    message,
};
use std::{
    borrow::Cow,
    time::{Duration, Instant},
};

const SESSIONS: &str = "information_schema.PROCESSLIST";
/// `ER_CANNOT_CONVERT_STRING`.
const CANNOT_SHOW: u32 = 3854;

/// Whether such a server can refuse its lists. Tried on 8.0, 8.4, 9.7 and 26.10.
pub(crate) fn may_be_refused(flavor: Flavor, version: &str) -> bool {
    flavor == Flavor::Mysql && flavor.version_at_least(version, [9, 0, 0])
}

/// What one reader knows about these lists. Each statement of it goes through here. Every read has a reader of its own, so
/// the next poll asks for the server's own lists again. Only a scan can be at work for longer than [`ASKS_AGAIN_AFTER`].
#[derive(Debug, Default)]
pub struct ServerLists {
    refused_at: Option<Instant>,
}

/// The statement that the server can't show has probably ended by then. No poll and no question takes that long.
const ASKS_AGAIN_AFTER: Duration = Duration::from_secs(60);

impl ServerLists {
    /// Whether the last statement had to do without them.
    pub fn are_refused(&self) -> bool {
        self.refused_at.is_some()
    }

    /// What to send for this statement at this moment.
    pub fn form<'a>(&mut self, sql: &'a str, now: Instant) -> Cow<'a, str> {
        let Some(refused_at) = self.refused_at else { return sql.into() };
        let Some(other) = instead_of(sql) else { return sql.into() };
        if now.saturating_duration_since(refused_at) < ASKS_AGAIN_AFTER {
            return other.into();
        }
        self.refused_at = None;
        sql.into()
    }

    /// What to send after this answer to the statement. The next ones get this form at once.
    pub fn other_form(&mut self, sql: &str, error: &Error, now: Instant) -> Option<String> {
        let Some(DatabaseCode::Number(code)) = native_code(error).filter(|_| !self.are_refused()) else { return None };
        let other = other_form_after(sql, code)?;
        self.refused_at = Some(now);
        Some(other)
    }
}

/// What to send after the server refused this statement with this number of its own.
pub fn other_form_after(sql: &str, code: u32) -> Option<String> {
    (code == CANNOT_SHOW).then(|| instead_of(sql)).flatten()
}

fn native_code(error: &Error) -> Option<DatabaseCode> {
    error.diagnostic().and_then(|diagnostic| diagnostic.native_code())
}

pub(crate) fn cannot_show_a_statement(error: &Error) -> bool {
    native_code(error) == Some(DatabaseCode::Number(CANNOT_SHOW))
}

/// The server's words for this error have the first of those characters, so a value of the application. They go no further.
pub fn without_the_text(error: Error) -> Error {
    if cannot_show_a_statement(&error) { refusal() } else { error }
}

/// Only without the Performance Schema nobody else is left to ask.
pub(crate) fn refusal() -> Error {
    Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, Some(DatabaseCode::Number(CANNOT_SHOW)))
        .with_message(message!("provider.mysql.sessions.unshown_without_instruments"))
}

/// What the other lists lack, and whose statement is the reason. `is_cut` if InnoDB's status text would have had it, and the
/// server ended that text before.
pub(crate) fn unshown(session: Option<u64>, is_cut: bool) -> SourceRefusal {
    let words = if is_cut {
        catalog_key!("provider.mysql.sessions.unshown_and_cut")
    } else {
        catalog_key!("provider.mysql.sessions.unshown")
    };
    SourceRefusal::unshown_session(words, session.map(|session| session.to_string()))
}

/// The same statement on the other lists. `None` if it reads neither of the server's own.
///
/// A list needs a name there. In these statements names are written small, and the words of SQL large.
pub(crate) fn instead_of(sql: &str) -> Option<String> {
    let put = |sql: &str, list: &str, other: &str| {
        let mut parts = sql.split(list);
        let mut whole = parts.next().unwrap_or_default().to_owned();
        for rest in parts {
            let has_a_name = rest.strip_prefix(' ').is_some_and(|rest| rest.starts_with(|c: char| c.is_lowercase()));
            whole.push_str(other);
            whole.push_str(if has_a_name { "" } else { " known" });
            whole.push_str(rest);
        }
        whole
    };
    let counted = sql.replace(&InnodbLists::Cheap.listed(), &listed());
    let other = put(&counted, SESSIONS, &sessions());
    let other = put(&other, &format!("information_schema.{TRANSACTIONS}"), &transactions());
    (other != sql).then_some(other)
}

/// Without the Performance Schema its lists are empty, and that is no answer. Then it's the server's own list again, and its
/// refusal stays one.
fn or_its_own(list: &str, columns: &str) -> String {
    format!("UNION ALL SELECT {columns} FROM {list} WHERE NOT @@GLOBAL.performance_schema")
}

fn sessions() -> String {
    const COLUMNS: &str = "ID,USER,HOST,DB,COMMAND,TIME,STATE,INFO";
    format!("(SELECT {COLUMNS} FROM performance_schema.processlist {})", or_its_own(SESSIONS, COLUMNS))
}

/// The transactions that are open, with who waits for a row.
///
/// Since when a session waits isn't there, nor how many rows a transaction has locked and changed. Its number is there only
/// for whoever waits, and 0 for everybody else. After `BEGIN`, the transaction is open here from that statement on, and
/// InnoDB's own list has it from the first table on. So one that only began is left out.
fn transactions() -> String {
    format!(
        "(SELECT COALESCE(w.trx,0) AS trx_id, t.PROCESSLIST_ID AS trx_mysql_thread_id,
    IF(w.trx IS NULL,'RUNNING','{LOCK_WAIT}') AS trx_state, w.lock_id AS trx_requested_lock_id,
    CONVERT_TZ(UTC_TIMESTAMP(6) - INTERVAL x.TIMER_WAIT DIV 1000000 MICROSECOND,'+00:00','SYSTEM') AS trx_started,
    CAST(NULL AS DATETIME) AS trx_wait_started, x.ISOLATION_LEVEL AS trx_isolation_level,
    CAST(NULL AS UNSIGNED) AS trx_rows_locked, CAST(NULL AS UNSIGNED) AS trx_rows_modified
   FROM performance_schema.threads t
   LEFT JOIN performance_schema.events_transactions_current x ON x.THREAD_ID=t.THREAD_ID AND x.EVENT_ID>0 AND x.STATE='ACTIVE'
   LEFT JOIN performance_schema.events_statements_current e ON e.THREAD_ID=t.THREAD_ID AND e.EVENT_ID=x.NESTING_EVENT_ID
    AND e.EVENT_NAME='statement/sql/begin'
   LEFT JOIN ({waits}) w ON w.thread=t.THREAD_ID
  WHERE t.PROCESSLIST_ID>0 AND (x.THREAD_ID IS NOT NULL AND e.THREAD_ID IS NULL OR w.trx IS NOT NULL)
  {its_own})",
        waits = waits(),
        its_own = or_its_own(
            &format!("information_schema.{TRANSACTIONS}"),
            "trx_id, trx_mysql_thread_id, trx_state, trx_requested_lock_id, trx_started, trx_wait_started,
    trx_isolation_level, trx_rows_locked, trx_rows_modified"
        )
    )
}

/// How many of those who wait for a row are listed. `NULL` if so many wait that nobody asked who they are.
fn listed() -> String {
    let now = gaps::waits_now(Flavor::Mysql);
    format!("IF({now}<={CLEARLY_SHORT},(SELECT COUNT(*) FROM ({waits}) w),NULL)", waits = waits())
}

/// The thread, the transaction and the lock of everybody who waits for a row. The thread beside a lock on a row can be another
/// one, so the lock on the table says whose transaction it is. See [`crate::lock_capture`].
///
/// The server puts every waiter beside everybody ahead of it. So this does without the list while many wait, as the
/// statements for MariaDB do.
fn waits() -> String {
    format!(
        "SELECT o.THREAD_ID AS thread, MIN(n.trx) AS trx, MIN(n.lock_id) AS lock_id
    FROM (SELECT r.REQUESTING_ENGINE_TRANSACTION_ID AS trx, MIN(r.REQUESTING_ENGINE_LOCK_ID) AS lock_id
      FROM (SELECT {now} AS waiting LIMIT 1) q
      STRAIGHT_JOIN performance_schema.data_lock_waits r ON q.waiting<={LONG_QUEUE} AND r.ENGINE='INNODB'
      GROUP BY r.REQUESTING_ENGINE_TRANSACTION_ID LIMIT {LONG_QUEUE}) n
    STRAIGHT_JOIN performance_schema.data_locks o
      ON o.ENGINE_TRANSACTION_ID=n.trx AND o.ENGINE='INNODB' AND o.LOCK_TYPE='TABLE'
    GROUP BY o.THREAD_ID LIMIT {LONG_QUEUE}",
        now = gaps::waits_now(Flavor::Mysql),
    )
}

#[cfg(test)]
mod tests;

/// For a test that asks a real server.
#[cfg(any(test, feature = "native-test-support"))]
pub mod test_support {
    use super::*;
    use crate::reads::{DECLARED, capture::recipes::Server};

    pub fn other_form(sql: &str) -> Option<String> {
        instead_of(sql)
    }

    /// The other form of every statement that the declared reads send to this server, with the name of the read.
    pub fn other_forms(version: &str) -> Vec<(&'static str, String)> {
        let server = Server { flavor: Flavor::of_version(version), version };
        let forms = DECLARED.iter().flat_map(|read| {
            let sent = (read.statements)(server).unwrap();
            sent.into_iter().filter_map(|sql| Some((read.id, instead_of(&sql)?)))
        });
        forms.collect()
    }
}

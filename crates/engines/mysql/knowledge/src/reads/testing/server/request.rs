//! The one request that runs in the database. It takes too long, or it sends its result to a client that takes no more
//! rows at some time.
use super::*;

const LONG: &str = "LongRequest";
/// The server waits this long for a client if the session says so. With the default of a minute it ends the statement
/// before anybody can see that no row is taken.
const EXPORT: &str = "ClientWait";
const SESSION: u64 = 51;
pub const REQUEST_THREAD: u64 = 94;
const STATEMENT: u64 = 3;
/// Nobody knows how long its statement usually takes. Then five minutes are too long.
const IS_NOT_LONG_FOR: u64 = 5 * 60;
/// The client takes the rows for so long. A poll sees that at least twice.
const TAKES_THEM_FOR: u64 = 150;
const ROWS_A_SECOND: u64 = 100;
const PICOSECONDS: u64 = 1_000_000_000_000;

/// What it has done until now.
struct Request {
    kind: &'static str,
    sql: &'static str,
    began: u64,
    seconds: u64,
    examined: u64,
    sent: u64,
}

impl Server {
    fn request(&self, at: Moment) -> Option<Request> {
        let of_kind = |kind, runs_before: u64, sql| {
            let began = at.lasts_from.saturating_sub(runs_before);
            let runs = self.has(kind) && (began..at.over_from).contains(&at.up);
            runs.then_some((kind, sql, began))
        };
        let export = "SELECT `id`, `name` FROM `orders` WHERE `customer_id` = 4711";
        let count = "SELECT COUNT(*) FROM `orders` `o` JOIN `orders` `p` ON `o`.`name` > `p`.`name` WHERE `p`.`customer_id` = 4711";
        let (kind, sql, began) =
            of_kind(EXPORT, TAKES_THEM_FOR, export).or_else(|| of_kind(LONG, IS_NOT_LONG_FOR, count))?;
        let sent = if kind == EXPORT { (at.up.min(at.lasts_from) - began) * ROWS_A_SECOND } else { 0 };
        let examined = if kind == EXPORT { sent } else { (at.up - began) * ROWS_A_SECOND };
        Some(Request { kind, sql, began, seconds: at.up - began, examined, sent })
    }

    /// MySQL makes it with SHA-256, and MariaDB with MD5.
    fn digest_of_the_request(&self) -> &'static str {
        const DIGEST: &str = "5e2f0c4b9a7d48316f0e1d2c3b4a59687f6e5d4c3b2a19080716253443526170";
        if self.flavor() == Flavor::Mysql { DIGEST } else { &DIGEST[..32] }
    }

    /// The only session in the database besides Culprit's own.
    pub(super) fn sessions(&self, at: Moment) -> Vec<Rec> {
        let Some(request) = self.request(at) else { return vec![] };
        let is_mysql = self.flavor() == Flavor::Mysql;
        let counts = ["lock_waiting_sessions", "waiting_sessions", "left_open_sessions", "row_waits_now"];
        let nobody = counts.map(|name| (name, Value::UInt(0)));
        let transaction = ["transaction_id", "transaction_state", "transaction_ms", "row_wait_ms"];
        let has_none = transaction.map(|name| (name, Value::Null));
        let row = Rec::from_values(vec![
            ("id", SESSION.into()),
            ("db", "shop".into()),
            ("user_name", "report".into()),
            ("host", "10.0.0.7".into()),
            ("command", "Query".into()),
            // Only the list of processes says that it sends something.
            ("state", if is_mysql { "executing".into() } else { Value::Null }),
            ("seconds", request.seconds.into()),
            ("thread_id", REQUEST_THREAD.into()),
            ("thread_type", "FOREGROUND".into()),
            ("thread_name", "thread/sql/one_connection".into()),
            ("instrumented", "YES".into()),
            ("statement_thread_id", REQUEST_THREAD.into()),
            ("event_id", STATEMENT.into()),
            ("timer_start", (request.began * PICOSECONDS).into()),
            ("elapsed_ps", (request.seconds * PICOSECONDS).into()),
            ("end_event_id", Value::Null),
            ("request_db", "shop".into()),
            ("query_hash", self.digest_of_the_request().into()),
            ("statement_event", "statement/sql/select".into()),
            ("observed_at", at.text().into()),
            ("row_waits_listed", 0u64.into()),
            ("kind", 3u64.into()),
            ("place", 1u64.into()),
            ("sessions", 1u64.into()),
            ("running_sessions", 1u64.into()),
        ]);
        vec![row.with_fields(&nobody).with_fields(&has_none)]
    }

    /// Who waits for its client. The server says it also while the client still takes rows, only slowly.
    pub(super) fn waits_for_clients(&self, at: Moment) -> Vec<Rec> {
        let state = if self.flavor() == Flavor::Mysql { "Sending to client" } else { "Writing to net" };
        let row = |request: Request| {
            Rec::from_values(vec![
                ("id", SESSION.into()),
                ("state", state.into()),
                ("event_id", STATEMENT.into()),
                ("rows_sent", request.sent.into()),
                ("application", "exporter".into()),
            ])
        };
        self.request(at).filter(|request| request.kind == EXPORT).map(row).into_iter().collect()
    }

    /// What the question about the request reads.
    pub(super) fn its_statement(&self, at: Moment) -> Vec<Rec> {
        let Some(request) = self.request(at) else { return vec![] };
        let text = [
            ("info", Value::Null),
            ("sql_text", request.sql.into()),
            ("sql_text_bytes", (request.sql.len() as u64).into()),
            ("is_listed", 0u64.into()),
            ("is_cut", 0u64.into()),
            ("rows_examined", request.examined.into()),
            ("rows_sent", request.sent.into()),
            ("created_tmp_tables", 0u64.into()),
            ("created_tmp_disk_tables", 0u64.into()),
            ("sort_merge_passes", 0u64.into()),
        ];
        self.sessions(at).into_iter().map(|row| row.with_fields(&text)).collect()
    }
}

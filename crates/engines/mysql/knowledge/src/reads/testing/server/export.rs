//! A session sends a long result, and at some time its client takes no more rows.
use super::*;

/// The server waits this long for a client if the session says so. With the default of a minute it ends the statement
/// before anybody can see that no row is taken.
const KIND: &str = "ClientWait";
const SESSION: u64 = 51;
const THREAD: u64 = 94;
const STATEMENT: u64 = 3;
const DIGEST: &str = "5e2f0c4b9a7d48316f0e1d2c3b4a59687f6e5d4c3b2a19080716253443526170";
const SQL: &str = "SELECT `id`, `name` FROM `orders` WHERE `customer_id` = 4711";
/// The client takes the rows for so long. A poll sees that at least twice.
const TAKES_THEM_FOR: u64 = 150;
const ROWS_A_SECOND: u64 = 100;
const PICOSECONDS: u64 = 1_000_000_000_000;

/// What it has done until now.
struct Export {
    began: u64,
    seconds: u64,
    sent: u64,
}

impl Server {
    fn export(&self, at: Moment) -> Option<Export> {
        let began = at.lasts_from.saturating_sub(TAKES_THEM_FOR);
        let runs = self.has(KIND) && (began..at.over_from).contains(&at.up);
        let sent = (at.up.min(at.lasts_from).saturating_sub(began)) * ROWS_A_SECOND;
        runs.then(|| Export { began, seconds: at.up - began, sent })
    }

    /// The only session in the database besides Culprit's own.
    pub(super) fn sessions(&self, at: Moment) -> Vec<Rec> {
        let Some(export) = self.export(at) else { return vec![] };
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
            ("seconds", export.seconds.into()),
            ("thread_id", THREAD.into()),
            ("thread_type", "FOREGROUND".into()),
            ("thread_name", "thread/sql/one_connection".into()),
            ("instrumented", "YES".into()),
            ("statement_thread_id", THREAD.into()),
            ("event_id", STATEMENT.into()),
            ("timer_start", (export.began * PICOSECONDS).into()),
            ("elapsed_ps", (export.seconds * PICOSECONDS).into()),
            ("end_event_id", Value::Null),
            ("request_db", "shop".into()),
            ("query_hash", DIGEST.into()),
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
        let row = |export: Export| {
            Rec::from_values(vec![
                ("id", SESSION.into()),
                ("state", state.into()),
                ("event_id", STATEMENT.into()),
                ("rows_sent", export.sent.into()),
                ("application", "exporter".into()),
            ])
        };
        self.export(at).map(row).into_iter().collect()
    }

    /// What the question about the request reads.
    pub(super) fn its_statement(&self, at: Moment) -> Vec<Rec> {
        let Some(export) = self.export(at) else { return vec![] };
        let text = [
            ("info", Value::Null),
            ("sql_text", SQL.into()),
            ("sql_text_bytes", (SQL.len() as u64).into()),
            ("rows_examined", export.sent.into()),
            ("rows_sent", export.sent.into()),
            ("created_tmp_tables", 0u64.into()),
            ("created_tmp_disk_tables", 0u64.into()),
            ("sort_merge_passes", 0u64.into()),
        ];
        self.sessions(at).into_iter().map(|row| row.with_fields(&text)).collect()
    }
}

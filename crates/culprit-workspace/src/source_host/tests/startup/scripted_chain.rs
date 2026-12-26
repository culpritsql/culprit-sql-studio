//! Sessions of the scripted server that wait for each other's locks. One poll finds them. By the time that the collector
//! asks for more they are gone, and the server knows only what it still keeps about them.

use super::scripted_server::{Server, native, text, with};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_mssql::activity::reads::held::fixture::census_row;
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql::sql_parameter::SqlParameter;
use serde_json::json;

/// What a session does while others wait for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum State {
    /// The lock of this resource, which this session has.
    WaitsFor { session: i64, kind: &'static str, resource: &'static str },
    /// Nobody holds it up, unless SQL Server itself does.
    Runs { wait: Option<&'static str> },
    /// The text is its last batch.
    Sleeps,
}

/// How the application sent a statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Sent {
    AsBatch,
    InProcedure,
    WithParameters,
}

#[derive(Clone, Copy)]
pub(super) struct Member {
    pub(super) session: i64,
    pub(super) state: State,
    pub(super) command: &'static str,
    /// The same in Query Store. The server has none for a `COMMIT` or an `EXECUTE`.
    pub(super) hash: Option<&'static str>,
    pub(super) sql: &'static str,
    pub(super) sent: Sent,
    /// How long its request had been there at the poll.
    pub(super) ms: i64,
}

/// Every procedure here has this name.
pub(super) const PROCEDURE: &str = "dbo.close_days";

/// What the server says about the transaction of the session that waits for nobody.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Holder {
    /// Its one statement is the whole transaction and still runs.
    OneStatement,
    /// Somebody opened the transaction before this statement.
    OpenTransaction,
    /// It's idle, and the transaction began in the last batch that it ran.
    LastBatch,
    /// It runs another statement by now.
    WentOn,
    Gone,
}

pub(super) struct Chain {
    /// The number of the poll that finds it, from 0 on.
    pub(super) seen_by: usize,
    pub(super) members: Vec<Member>,
    pub(super) holder: Holder,
    pub(super) object: &'static str,
}

impl Member {
    /// SQL Server names the text by it, and each session here has another one.
    fn handle(&self) -> String {
        if self.sent != Sent::InProcedure {
            return format!("02{:038X}{}", self.session, "0".repeat(24));
        }
        // A procedure's handle has its database and its own number in it, with the lowest byte first.
        let number: String = (self.session as u32).to_le_bytes().iter().map(|byte| format!("{byte:02X}")).collect();
        format!("03000700{number}{}", "0".repeat(48))
    }

    fn transaction(&self) -> i64 {
        1_000 + self.session
    }

    fn row(&self, server: &Server, now: DateTime<Utc>) -> NativeRow {
        let began = text(native(now - TimeDelta::milliseconds(self.ms)));
        if self.state == State::Sleeps {
            let idle = server.row(&census_row(self.session, None, "Sleeping"), now);
            let transaction = [
                ("open_transaction_count", Val::Int(1)),
                ("transaction_id", Val::Int(self.transaction())),
                ("transaction_start", began),
            ];
            return with(&idle, &transaction);
        }
        let (blocker, wait, resource) = match self.state {
            State::WaitsFor { session, kind, resource } => (session, text(kind), text(resource)),
            State::Runs { wait } => (0, wait.map_or(Val::Null, text), Val::Null),
            State::Sleeps => unreachable!(),
        };
        let request = server.row(&census_row(self.session, Some(0), "Running"), now);
        let since = if blocker == 0 { Val::Null } else { text(native(server.since)) };
        let waited = if matches!(wait, Val::Null) { Val::Null } else { Val::Int(self.ms) };
        with(
            &request,
            &[
                ("request_generation", began.clone()),
                ("transaction_id", Val::Int(self.transaction())),
                ("transaction_start", began),
                ("elapsed_ms", Val::Int(self.ms)),
                ("command", text(self.command)),
                ("query_hash", self.hash.map_or(Val::Null, text)),
                ("sql_handle", text(self.handle())),
                ("statement_start", Val::Int(0)),
                ("statement_end", Val::Int(-1)),
                ("wait_type", wait),
                ("wait_resource", resource),
                ("wait_ms", waited),
                ("blocking_session_id", Val::Int(blocker)),
                ("blocker_generation", since),
            ],
        )
    }
}

impl Chain {
    pub(super) fn rows(&self, server: &Server, now: DateTime<Utc>) -> Vec<NativeRow> {
        self.members.iter().map(|member| member.row(server, now)).collect()
    }

    /// The answer about what the poll saw, if this is a question about it.
    pub(super) fn recalled(&self, parameters: &[SqlParameter], now: DateTime<Utc>) -> Option<Vec<NativeRow>> {
        let Some(SqlParameter::Text(asked)) = parameters.first() else { return None };
        let read_at = text(now.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string());
        // A question says its own number. They don't have to come in that order.
        let numbered = |element: &str| {
            let start = format!("<{element} ");
            let numbered = |question: &str| {
                let ordinal = attribute(question, "ordinal").and_then(|ordinal| ordinal.parse().ok());
                (question.to_owned(), ordinal.unwrap_or_else(|| panic!("{question}")))
            };
            asked.split(&start).skip(1).map(numbered).collect::<Vec<(_, i64)>>()
        };
        Some(if asked.starts_with("<texts>") {
            numbered("text").into_iter().map(|(wanted, ordinal)| self.text_of(&wanted, ordinal)).collect()
        } else if asked.starts_with("<heads>") {
            numbered("head").into_iter().map(|(head, ordinal)| self.transaction_of(&head, ordinal, &read_at)).collect()
        } else if asked.starts_with("<locks>") {
            let name = |ordinal| {
                NativeRow::of(&[
                    ("ordinal", Val::Int(ordinal)),
                    ("name", text(self.object)),
                    ("index_name", Val::Null),
                    ("type", text("U")),
                    ("read_at", read_at.clone()),
                ])
            };
            numbered("lock").into_iter().map(|(_, ordinal)| name(ordinal)).collect()
        } else {
            return None;
        })
    }

    fn member(&self, session: i64) -> Option<&Member> {
        self.members.iter().find(|member| member.session == session)
    }

    fn text_of(&self, wanted: &str, ordinal: i64) -> NativeRow {
        let of_a_statement = self.members.iter().find(|member| wanted.contains(&member.handle()));
        // An idle session has no handle, and the server finds its last batch by the session.
        let session = || attribute(wanted, "session").and_then(|session| session.parse().ok());
        let member = of_a_statement.or_else(|| self.member(session()?)).unwrap_or_else(|| panic!("{wanted}"));
        let is_last_batch = member.state == State::Sleeps;
        NativeRow::of(&[
            ("ordinal", Val::Int(ordinal)),
            ("missing", Val::Null),
            ("encrypted", Val::Null),
            ("bytes", Val::Int(member.sql.encode_utf16().count() as i64 * 2)),
            ("payload", text(member.sql)),
            ("module_name", if member.sent == Sent::InProcedure { text(PROCEDURE) } else { Val::Null }),
            ("last_handle", if is_last_batch { text(member.handle()) } else { Val::Null }),
            ("last_database", if is_last_batch { Val::Int(7) } else { Val::Null }),
        ])
    }

    /// As SQL Server 2025 answered in the recorded cases of `request_work::lock_proof`. These servers are databases in
    /// Azure, which show nobody but their owner how a request was started.
    fn transaction_of(&self, head: &str, ordinal: i64, read_at: &Val) -> NativeRow {
        let session = attribute(head, "session").and_then(|session| session.parse().ok());
        let Some(member) = self.member(session.unwrap_or_else(|| panic!("{head}"))) else {
            return not_visible(ordinal, read_at);
        };
        let is_there = self.holder != Holder::Gone;
        let is_idle = is_there && member.state == State::Sleeps;
        let runs = is_there && self.holder != Holder::WentOn && !is_idle;
        let level = match member.sent {
            Sent::AsBatch => 0,
            Sent::InProcedure => 1,
            Sent::WithParameters => 2,
        };
        let in_procedure = runs && member.sent == Sent::InProcedure;
        let opened = self.holder != Holder::OneStatement;
        let of_the_transaction = |value: Val| if is_there { value } else { Val::Null };
        let owner = member.transaction().to_string();
        let lock = json!([{ "mode": "X", "status": "GRANT", "owner": "TRANSACTION", "owner_id": owner }]);
        NativeRow::of(&[
            ("ordinal", Val::Int(ordinal)),
            ("read_at", read_at.clone()),
            ("list", text("read")),
            ("locks_held", Val::Int(6_266)),
            ("all_visible", Val::Bool(true)),
            ("clr_enabled", Val::Int(0)),
            ("started", text("not-asked")),
            ("has_service_broker", Val::Bool(false)),
            ("still_runs", Val::Bool(runs)),
            ("still_idle", Val::Bool(is_idle)),
            ("named_as_blocker", Val::Bool(is_there)),
            ("command", if runs { text(member.command) } else { Val::Null }),
            ("nest_level", if runs { Val::Int(level) } else { Val::Null }),
            ("requests", Val::Int(i64::from(runs))),
            ("transaction_name", of_the_transaction(text(if opened { "user_transaction" } else { member.command }))),
            ("transaction_type", of_the_transaction(Val::Int(1))),
            ("opened_by_user", of_the_transaction(Val::Bool(opened))),
            ("enlisted", of_the_transaction(Val::Bool(false))),
            ("bound", of_the_transaction(Val::Bool(false))),
            ("module_type", if in_procedure { text("P") } else { Val::Null }),
            ("native", if in_procedure { Val::Bool(false) } else { Val::Null }),
            ("event_type", Val::Null),
            ("sent_as_such", Val::Null),
            ("named_parameters", if runs && level == 2 { Val::Bool(true) } else { Val::Null }),
            ("connections", if is_idle { Val::Int(1) } else { Val::Null }),
            ("began_in_last_request", if is_idle { Val::Bool(self.holder == Holder::LastBatch) } else { Val::Null }),
            ("cursors", Val::Null),
            ("locks", if is_there { text(lock.to_string()) } else { Val::Null }),
        ])
    }
}

/// The login may see only sessions of its own database, and this one is in another.
fn not_visible(ordinal: i64, read_at: &Val) -> NativeRow {
    let known = [
        ("ordinal", Val::Int(ordinal)),
        ("read_at", read_at.clone()),
        ("list", text("refused")),
        ("all_visible", Val::Bool(false)),
        ("clr_enabled", Val::Int(0)),
        ("started", text("not-asked")),
        ("has_service_broker", Val::Bool(false)),
        ("still_runs", Val::Bool(false)),
        ("still_idle", Val::Bool(false)),
        ("named_as_blocker", Val::Bool(true)),
    ];
    let unknown = [
        "requests",
        "locks_held",
        "command",
        "nest_level",
        "transaction_name",
        "transaction_type",
        "opened_by_user",
        "enlisted",
        "bound",
        "module_type",
        "native",
        "event_type",
        "sent_as_such",
        "named_parameters",
        "connections",
        "began_in_last_request",
        "cursors",
        "locks",
    ];
    NativeRow::of(&known.into_iter().chain(unknown.map(|column| (column, Val::Null))).collect::<Vec<_>>())
}

pub(super) fn attribute<'a>(element: &'a str, name: &str) -> Option<&'a str> {
    element.split(&format!("{name}=\"")).nth(1)?.split('"').next()
}

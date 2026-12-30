//! Sessions of the scripted server that wait for each other's locks. One poll finds them. By the time that the collector
//! asks for more they are gone, and the server knows only what it still keeps about them.

use super::scripted_server::{Server, text, with};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_mssql::activity::reads::held::fixture::census_row;
use culprit_mssql::activity::reads::roster::fixture::OF_THE_SERVER;
use culprit_mssql::replication::recovery::is_redo;
use culprit_mssql::request_work::lock_proof::recorded;
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql::sql_parameter::SqlParameter;
use serde_json::{Value, json};
use std::collections::BTreeMap;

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
    /// A script made this session on a real server, and that server's answer is recorded.
    Played(Played),
}

/// One of the recorded cases of `lock_proof`, whose script knows which statement took the lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Played {
    pub(super) case: &'static str,
    pub(super) on: PlayedOn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PlayedOn {
    /// SQL Server with the question that Azure SQL Database gets from a login that doesn't own the database.
    Azure,
    OwnServer,
    /// The same with optimized locking.
    OptimizedLocking,
}

impl Played {
    /// Only the number of the database is changed, because the scripted ones all have the same.
    fn answer(self) -> Value {
        let mut line = match self.on {
            PlayedOn::Azure => recorded::recorded_for_a_guest(self.case),
            PlayedOn::OwnServer => recorded::recorded(self.case),
            PlayedOn::OptimizedLocking => recorded::recorded_with_optimized_locking(self.case),
        };
        let resource = line["wait"][1].as_str().unwrap().replace(": 5:", ": 7:");
        line["wait"][1] = resource.into();
        if let Some(of_a_procedure) = line["handle"].as_str().and_then(|handle| handle.strip_prefix("03000500")) {
            line["handle"] = format!("03000700{of_a_procedure}").into();
        }
        line
    }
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

    /// `knows` is whether our login sees a session. Of any other one SQL Server says only the number.
    fn row(&self, server: &Server, now: DateTime<Utc>, knows: impl Fn(i64) -> bool) -> NativeRow {
        let began = text(server.native(now - TimeDelta::milliseconds(self.ms)));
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
        let since = if knows(blocker) { text(server.native(server.since)) } else { Val::Null };
        let waited = if matches!(wait, Val::Null) { Val::Null } else { Val::Int(self.ms) };
        let request = with(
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
        );
        if is_redo(self.command) { of_the_server(request) } else { request }
    }
}

/// SQL Server names no program and no text for what it does itself.
fn of_the_server(request: NativeRow) -> NativeRow {
    let unnamed =
        ["program_name", "host_name", "client_interface_name", "sql_handle", "statement_start", "statement_end"];
    let mut columns: Vec<_> = unnamed.into_iter().map(|name| (name, Val::Null)).collect();
    columns.extend([("login_name", text("sa")), ("state", text("background")), (OF_THE_SERVER, Val::Bool(true))]);
    with(&request, &columns)
}

impl Chain {
    pub(super) fn rows(&self, server: &Server, now: DateTime<Utc>) -> Vec<NativeRow> {
        let row = |member: &Member| {
            let row = member.row(server, now, |session| self.member(session).is_some());
            self.played().map_or(row.clone(), |answer| with(&row, &as_played(member, &answer)))
        };
        self.members.iter().map(row).collect()
    }

    fn played(&self) -> Option<Value> {
        match self.holder {
            Holder::Played(played) => Some(played.answer()),
            _ => None,
        }
    }

    /// The name of the text that a member ran, as the poll has shown it.
    fn handle(&self, member: &Member) -> String {
        let played = self.played().filter(|_| matches!(member.state, State::Runs { .. }));
        let played = played.and_then(|answer| answer["handle"].as_str().map(str::to_owned));
        played.unwrap_or_else(|| member.handle())
    }

    /// The answer about what the poll saw, if this is a question about it.
    pub(super) fn recalled(
        &self,
        sql: &str,
        parameters: &[SqlParameter],
        now: DateTime<Utc>,
    ) -> Option<Vec<NativeRow>> {
        let read_at = text(now.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string());
        if recorded::asks_about_heads(sql) {
            let heads = recorded::heads_asked_about(parameters);
            return Some(heads.iter().map(|head| self.transaction_of(head, &read_at)).collect());
        }
        let Some(SqlParameter::Text(asked)) = parameters.first() else { return None };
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
        let of_a_statement = self.members.iter().find(|member| wanted.contains(&self.handle(member)));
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
    fn transaction_of(&self, head: &BTreeMap<&str, &SqlParameter>, read_at: &Val) -> NativeRow {
        let number = |name: &str| match head[name] {
            SqlParameter::Integer(number) => *number,
            missing => panic!("{name} is {missing:?}"),
        };
        let ordinal = number("ordinal");
        let Some(member) = self.member(number("session_id")) else {
            return not_visible(ordinal, read_at);
        };
        if let Some(answer) = self.played() {
            return with(&recorded::row(ordinal, &answer), &[("read_at", read_at.clone())]);
        }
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

/// What the poll saw in a recorded case: the lock that somebody waits for, the transaction that has it, and where the
/// statement stands that this one ran.
fn as_played(member: &Member, answer: &Value) -> Vec<(&'static str, Val)> {
    let shown = |value: &Value| value.as_str().map_or(Val::Null, text);
    if let State::WaitsFor { .. } = member.state {
        return vec![("wait_type", shown(&answer["wait"][0])), ("wait_resource", shown(&answer["wait"][1]))];
    }
    let number = |name: &str| Val::Int(answer[name].as_i64().unwrap());
    let mut columns = vec![("transaction_id", number("transaction"))];
    if let State::Runs { .. } = member.state {
        columns.extend([
            ("command", shown(&answer["look"]["command"])),
            ("sql_handle", shown(&answer["handle"])),
            ("statement_start", number("begin")),
            ("statement_end", number("end")),
        ]);
    }
    columns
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

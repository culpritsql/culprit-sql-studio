//! A whole collector that reads through the installed SQL Server reader. Only the server's rows, the archive and the
//! warehouse are stand-ins, and a test reads back what they got.

use super::every_analysis::WrittenDown;
use super::investigation_case::columns;
use super::recorded_reads::{self, RecordedReads};
use super::scripted_chain::{Chain, State, attribute};
use super::scripted_deadlock::ScriptedDeadlock;
use super::shard::{self, Archive, COPY, Samples, Warehouse, schedule};
use super::*;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_collector::clock;
use culprit_core::WarehouseWindowReport;
use culprit_core::evidence::{NativeRange, RangeManifest};
use culprit_core::telemetry::{ExportedRecord, RecipeDescriptor, RecipeSelector};
use culprit_evidence::analytical::{catalog::LogicalCatalog, envelope::Envelope};
use culprit_evidence::delivery::recovery::{TypedRecoveryRecords, reopen};
use culprit_mssql::activity::reads::held::fixture::{awaiting_command, census_row, details, without_statement};
use culprit_mssql::activity::reads::held::{
    current_execution_profile_fixture as profile, memory, page_targets::shared_tempdb,
};
use culprit_mssql::activity::reads::{query_memory, roster};
use culprit_mssql::instance::AUTHORITY_CHECKS;
use culprit_mssql::plan_capture::layout::Detail;
use culprit_mssql::query_store::reads::compilation::RECORDING_SQL;
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql::sql_parameter::SqlParameter;
use culprit_mssql::statement_texts;
use culprit_mssql_provider::native_test_support::scripted::{
    self, ClosingHour, RecordedHours, ScriptError, page_targets,
};
use culprit_native_collector::collector_service::config::{Decoder, FileFeedConfig, LogFiles, LogFolder};
use culprit_protocol::{
    RecipePurpose, TelemetryStream, connection::ConnectionSpec, source_observation::SourceObservation,
};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;

/// A request that waits here has a text, but SQL Server names no statement of it until it is compiled.
pub(super) const COMPILE_QUEUE: &str = "RESOURCE_SEMAPHORE_QUERY_COMPILE";
/// The session that every waiting request names.
pub(super) const NAMED: i64 = 55;
/// The one that this session has open, if it has one.
pub(super) const TRANSACTION: i64 = 900;
/// All databases of a server or a pool share it.
const TEMPDB: i64 = 2;
/// Why a poll of a whole server shows a session: it is one of the server's.
const ANY_DATABASE: i64 = 6;
/// A request that already waited this long still waits when a follow-up asks for it. The others have ended.
pub(super) const LASTING_MS: i64 = 5_000;
/// A request that has run for so long is slow at the first poll, although nobody knows how long it usually takes.
pub(super) const SLOW_MS: i64 = culprit_protocol::collector_fleet::UNKNOWN_RUN_MS as i64 + 5_000;
/// This one is slow at the second poll.
pub(super) const SOON_SLOW_MS: i64 = SLOW_MS - 45_000;
/// SQL that a customer wrote. Nobody asked the server for it.
pub(super) const CUSTOMER_TEXT: &str = "UPDATE orders SET card = '4111-1111'";

/// The server that runs a database in Azure, for a test in which it matters which one it is and since when it runs.
#[derive(Clone)]
pub(super) struct RunsOn {
    /// `database_edition`. Only Hyperscale names its replicas.
    pub(super) tier: &'static str,
    /// An elastic pool and the smallest tiers show it only to a server role. The same goes for most of what the server does
    /// beside its sessions and requests.
    pub(super) shows_its_start: bool,
    /// Some pools are less strict than that and hide nothing else.
    pub(super) shows_the_rest: bool,
    pub(super) started: DateTime<Utc>,
    /// Each time the collector connected. Without any, each read opens a connection of its own.
    pub(super) connected: Vec<DateTime<Utc>>,
    /// Then everybody has to log in again.
    pub(super) restarts: Option<DateTime<Utc>>,
}

impl RunsOn {
    /// A pool that shows its start only to a role, and maybe the rest too.
    pub(super) fn a_pool(since: DateTime<Utc>, shows_the_rest: bool) -> Self {
        let (started, connected) = (since - TimeDelta::hours(1), vec![since]);
        Self { tier: "GeneralPurpose", shows_its_start: false, shows_the_rest, started, connected, restarts: None }
    }

    fn login_of_the_collector(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        self.connected.iter().copied().filter(|at| *at <= now).max().unwrap_or(now)
    }

    /// What it says of itself in the rows that ask for it, and in the others only about its tier.
    fn says(&self, now: DateTime<Utc>, is_asked: bool) -> Vec<(&'static str, Val)> {
        let mut says = vec![("database_edition", text(self.tier))];
        says.extend((self.tier != "Hyperscale").then_some(("replica_id", Val::Null)));
        if is_asked {
            let shown = |value| if self.shows_its_start { value } else { Val::Null };
            says.extend([
                ("local_epoch_visible", Val::Bool(self.shows_its_start)),
                ("local_process_id", shown(Val::Int(11))),
                ("local_started_ticks", shown(Val::Int(1_000))),
                ("local_now_ticks", shown(Val::Int(1_000 + (now - self.started).num_milliseconds()))),
                ("local_started_without_offset", shown(text(local(self.started, 0)))),
                ("collector_session_id", Val::Int(71)),
                ("collector_login_without_offset", text(local(self.login_of_the_collector(now), 0))),
            ]);
        }
        says
    }
}

/// On a clock that is so many hours ahead of UTC.
pub(super) fn local(at: DateTime<Utc>, ahead: i64) -> String {
    (at + TimeDelta::hours(ahead)).format("%Y-%m-%dT%H:%M:%S%.6f").to_string()
}

pub(super) fn text(value: impl Into<String>) -> Val {
    Val::Text(value.into())
}

/// The same GUID for the same text, always. A read that names a database by its GUIDs refuses anything else.
fn guid(of: &str) -> String {
    let hex = culprit_model::plan::digest(of.as_bytes());
    [&hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32]].join("-")
}

pub(super) fn with(row: &NativeRow, extra: &[(&str, Val)]) -> NativeRow {
    let mut columns = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    columns.retain(|(name, _)| extra.iter().all(|(changed, _)| changed != name));
    columns.extend_from_slice(extra);
    NativeRow::of(&columns)
}

/// What the server says about the session that a request waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Owner {
    Login,
    Nobody,
    LoginUnknown,
    /// The session ID belongs to somebody else by now.
    EarlierLogin,
}

#[derive(Clone)]
pub(super) struct Wait {
    pub(super) session: i64,
    pub(super) kind: &'static str,
    pub(super) page: &'static str,
    /// How long it had waited at the first poll. A later request has a negative number.
    pub(super) ms: i64,
    pub(super) has_statement: bool,
    pub(super) owner: Owner,
}

/// A right that a login can lack. SQL Server then shows less, and says so in a column of its answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Right {
    /// To see the tasks of other sessions.
    SeeTasks,
    /// To see what a page belongs to.
    SeePages,
}

/// The engine edition that a server reports. Azure SQL Database hides more about a statement than the others.
pub(super) const AZURE: i64 = 5;
pub(super) const ENTERPRISE: i64 = 3;

/// One answer of the server, or its refusal.
pub(super) type Reply = std::result::Result<Vec<NativeRow>, ScriptError>;
/// One set of rows for each result of the statement.
type Answered = std::result::Result<Vec<Vec<NativeRow>>, ScriptError>;

/// One reply per result set, in dispatch order. A batch consumes all its replies in a single call.
pub(super) type Answers = fn(&Server, &[SqlParameter], DateTime<Utc>) -> Vec<Reply>;

/// What the server answers to one investigation. A poll that finds a fitting request is what starts it.
#[derive(Clone, Copy)]
pub(super) struct Script {
    /// The recipe. A test counts by it how often somebody asked.
    pub(super) recipe: &'static str,
    /// Tells the statement that looks for the subject from every other one, by the one before it and its own text.
    pub(super) asks: fn(&str, &str) -> bool,
    pub(super) answers: Answers,
}

/// Tells the statement that stalls from its text, its parameters and the time.
pub(super) type Stall = Box<dyn Fn(&str, &[SqlParameter], DateTime<Utc>) -> bool + Send>;

/// Changes the rows of a healthy server in its answer to a statement of a report.
pub(super) type Reports = Box<dyn Fn(&str, Vec<NativeRow>, DateTime<Utc>) -> Vec<NativeRow> + Send>;

/// What the scripted server answers, and what it was asked.
pub(super) struct Server {
    database: String,
    /// The connection that leads to it.
    pub(super) connection: String,
    pub(super) edition: i64,
    /// `None` if a test doesn't ask who runs the database. Its clock is then two hours ahead of UTC.
    pub(super) runs_on: Option<RunsOn>,
    pub(super) since: DateTime<Utc>,
    /// One census each. Later ones find nobody waiting.
    pub(super) waits: Vec<Vec<Wait>>,
    /// What a poll shows of every session, for a test that needs more than the usual columns.
    pub(super) as_polled: fn(NativeRow) -> NativeRow,
    pub(super) first_census: Option<DateTime<Utc>>,
    pub(super) censuses: usize,
    /// When each of them came.
    pub(super) polled_at: Vec<DateTime<Utc>>,
    /// With it, every census finds requests that have only just begun to wait.
    pub(super) hour: Option<ClosingHour>,
    /// A Query Store that goes on for hours.
    pub(super) hours: Option<RecordedHours>,
    /// Changes when the server starts again.
    pub(super) started: i64,
    /// Changes when somebody restores the database.
    pub(super) fork: &'static str,
    /// Sessions that one poll finds beside the ones that wait.
    pub(super) chains: Vec<Chain>,
    /// The chain that a poll found is still there when the collector asks about it.
    pub(super) chains_last: bool,
    /// The rows of the chain in the last poll.
    chained: Vec<NativeRow>,
    /// Who was there when somebody asked. The next statement is about them.
    seen: Vec<NativeRow>,
    /// `None` if nobody set up the event session.
    pub(super) deadlocks: Option<Vec<ScriptedDeadlock>>,
    /// The first statement that fits runs into its time limit. The server confirms its end.
    pub(super) stalls: Option<Stall>,
    /// With the connection whose statement it answers now.
    talk: Talk,
    pub(super) scripts: Vec<Script>,
    pub(super) lacks: Option<Right>,
    /// The login may not read this view at all.
    pub(super) refuses: Option<&'static str>,
    /// It accepts no connection from the first of these times to the other one.
    pub(super) away: Option<(DateTime<Utc>, DateTime<Utc>)>,
    /// The numbers with which this server isn't as idle as the others when a read asks for its load.
    pub(super) load: Vec<(&'static str, Val)>,
    /// When a read asked for it.
    pub(super) load_checks: Vec<DateTime<Utc>>,
    /// The statement and the plan of a session. None if each session has a statement of its own and names no plan.
    pub(super) work: Option<fn(i64) -> i64>,
    /// What the cache holds for the running statement of a session. The plan of any other one is gone.
    pub(super) plans: BTreeMap<i64, NativeRow>,
    /// Each scripted investigation that somebody asked, and when.
    pub(super) investigated: Vec<(&'static str, DateTime<Utc>)>,
    pub(super) statements: Vec<(String, usize)>,
    /// How often somebody asked about a request that waited for a page.
    pub(super) page_questions: usize,
    /// What the collector watches here: this database, or the server with all its databases.
    pub(super) watched: CollectionSubject,
    /// With them, the collector has the schedule of a user who configures nothing. Without them it has only the poll, and
    /// the history of queries or of deadlocks if the server has one.
    pub(super) recorded: Option<RecordedReads>,
    /// The trouble that the reports of the standard schedule show.
    pub(super) reports: Option<Reports>,
    /// The name of its machine, if it isn't the one of every other server here.
    host: Option<&'static str>,
}

/// What the server has said to one connection. Several reads ask it at the same moment.
#[derive(Default)]
struct Talk {
    /// The last statement.
    before: String,
    /// The rest of what a follow-up reads about a request that still waits.
    followup: VecDeque<Reply>,
}

impl Server {
    pub(super) fn new(database: &str, waits: Vec<Vec<Wait>>) -> Self {
        let since = clock::now() - TimeDelta::hours(1);
        Self {
            database: database.into(),
            connection: database.into(),
            edition: AZURE,
            runs_on: None,
            since,
            waits,
            as_polled: |row| row,
            first_census: None,
            censuses: 0,
            polled_at: vec![],
            hour: None,
            hours: None,
            started: 100,
            fork: "native-recovery-fork",
            chains: vec![],
            chains_last: false,
            chained: vec![],
            seen: vec![],
            deadlocks: None,
            stalls: None,
            talk: Talk::default(),
            scripts: vec![],
            lacks: None,
            refuses: None,
            away: None,
            load: vec![],
            load_checks: vec![],
            work: None,
            plans: BTreeMap::new(),
            investigated: vec![],
            statements: vec![],
            page_questions: 0,
            watched: CollectionSubject::Database,
            recorded: None,
            reports: None,
            host: None,
        }
    }

    /// A server that has a copy of this database and only answers reads. Its process is another one.
    pub(super) fn copy_of(database: &str, waits: Vec<Vec<Wait>>) -> Self {
        Self { connection: format!("{database}{COPY}"), ..Self::new(database, waits) }
    }

    fn is_copy(&self) -> bool {
        self.connection.ends_with(COPY)
    }

    /// The server's own clock. In Azure SQL Database it is always UTC.
    pub(super) fn native(&self, at: DateTime<Utc>) -> String {
        local(at, if self.runs_on.is_some() { 0 } else { 2 })
    }

    /// As a user has it who configures nothing.
    pub(super) fn on_the_standard_schedule(mut self) -> Self {
        self.deadlocks.get_or_insert_default();
        self.recorded = Some(RecordedReads::of(self.edition, &self.watched));
        self
    }

    /// Only a server with a place for several databases can be watched as a whole.
    pub(super) fn watched_as_a_whole(mut self) -> Self {
        assert_ne!(self.edition, AZURE);
        self.watched = recorded_reads::whole_server();
        self
    }

    /// The server on which that database is. Both show the same sessions.
    pub(super) fn watched_as_the_server_of(mut self, database: &Self) -> Self {
        (self.edition, self.since, self.first_census) = (database.edition, database.since, database.first_census);
        self.scripts.clone_from(&database.scripts);
        self.watched_as_a_whole()
    }

    /// On another machine than all other servers here. Whoever watches the server itself knows it by that name too.
    pub(super) fn on_machine(mut self, name: &'static str) -> Self {
        self.host = Some(name);
        let itself = self.row(&scripted::metadata_of(self.edition), clock::now());
        if let CollectionSubject::Shared { resource } = &mut self.watched {
            *resource = culprit_mssql::instance::observation(&itself).unwrap().identity().unwrap().clone();
        }
        self
    }

    pub(super) fn row(&self, row: &NativeRow, now: DateTime<Utc>) -> NativeRow {
        let restarted = self.runs_on.as_ref().and_then(|runs_on| runs_on.restarts).filter(|at| *at <= now);
        let logged_in = text(self.native(restarted.unwrap_or(self.since)));
        let mut changed = vec![
            ("observed_at", text(now.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string())),
            ("native_observed_at", text(self.native(now))),
            ("session_generation", logged_in.clone()),
            ("last_request_start", logged_in.clone()),
            ("last_request_end", logged_in.clone()),
        ];
        let has = |name: &str| row.columns().any(|(column, _)| column == name);
        if has("checked_session_generation") {
            // The check of a request says the same about its session as the row before it.
            changed.push(("checked_session_generation", logged_in));
        }
        // A row without a name is of something that no single database has, such as the log of tempdb.
        let is_named = |name: &str| row.columns().any(|(column, value)| column == name && *value != Val::Null);
        for name in [
            "database_name",
            "catalog_database_name",
            "session_database",
            "session_database_name",
            "work_database_name",
        ] {
            if is_named(name) {
                changed.push((name, text(self.database.as_str())));
            }
        }
        for name in ["sample_at", "profiles_observed_from"] {
            if has(name) {
                changed.push((name, text(now.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string())));
            }
        }
        let id = |name: &str| text(guid(&format!("{name} of {}", self.database)));
        let ids = if self.edition == AZURE {
            ["incarnation", "physical_incarnation", "database_file_guid"].map(|name| (name, id(name))).to_vec()
        } else {
            let fork = ("recovery_fork_guid", text(guid(self.fork)));
            let own = [("database_file_guid", id("database_file_guid")), ("database_guid", id("database_guid")), fork];
            // Only Azure SQL Database has these two.
            own.into_iter().chain([("incarnation", Val::Null), ("physical_incarnation", Val::Null)]).collect()
        };
        changed.extend(ids.into_iter().filter(|(name, _)| has(name)));
        let of_copy = [
            ("updateability", text("READ_ONLY")),
            ("replica_id", text("5b1f0a52-6c0e-4d0b-9b57-3b8f6f2f9e11")),
            ("local_process_id", Val::Int(12)),
            ("local_started_ticks", Val::Int(50)),
        ];
        changed.extend(of_copy.into_iter().filter(|(name, _)| self.is_copy() && has(name)));
        if self.edition != AZURE && !self.is_copy() && has("database_wide") && has("replica_id") {
            // Only Azure SQL Database says which of its copies answers. The copies of an availability group keep their names.
            changed.push(("replica_id", Val::Null));
        }
        let hidden = self.lacks.map(|right| match right {
            Right::SeeTasks => ("task_visibility", Val::Bool(false)),
            Right::SeePages => ("page_permission", Val::Int(0)),
        });
        changed.extend(hidden.filter(|(name, _)| has(name)));
        if let Some(runs_on) = &self.runs_on {
            let is_asked = has("local_epoch_visible");
            changed.extend(runs_on.says(now, is_asked).into_iter().filter(|(name, _)| is_asked || has(name)));
        }
        let server = scripted::database_context(self.edition);
        if self.edition != AZURE && has("server_version") {
            // Every row that names the server says the same about it.
            let named = server.columns().filter(|(name, _)| ["edition", "major", "server_version"].contains(name));
            changed.extend(named.map(|(name, value)| (name, value.clone())));
        }
        // Only Hyperscale has page servers. Every row that names the database says whether a request counts its reads there.
        const PAGE_SERVERS: &str = "request_page_server_read_capability";
        if has("database_wide") || has(PAGE_SERVERS) {
            let tier = self.runs_on.as_ref().map_or("Hyperscale", |runs_on| runs_on.tier);
            changed.push((PAGE_SERVERS, Val::Int(i64::from(self.edition == AZURE && tier == "Hyperscale"))));
        }
        let its_name = scripted::metadata_of(self.edition);
        if has("machine_name") && has("major") {
            let named = its_name.columns().filter(|(name, _)| ["edition", "major"].contains(name));
            changed.extend(named.map(|(name, value)| (name, value.clone())));
        }
        let names = self.host.iter().flat_map(|host| ["server_name", "machine_name"].map(|name| (name, text(*host))));
        changed.extend(names.filter(|(name, _)| has(name)));
        with(row, &changed)
    }

    /// A script plays a server that says who it is. This one says it in each row as in its other answers.
    fn without_what_it_hides(&self, mut rows: Vec<NativeRow>, now: DateTime<Utc>) -> Vec<NativeRow> {
        let Some(runs_on) = &self.runs_on else { return rows };
        for row in rows.iter_mut().filter(|row| recorded_reads::cell(row, "local_epoch_visible").is_some()) {
            *row = with(row, &runs_on.says(now, true));
        }
        rows
    }

    /// A request that the last poll found, as the server shows it now.
    pub(super) fn found(&self, session: i64, now: DateTime<Utc>) -> Option<NativeRow> {
        let last = self.waits.get(self.censuses.checked_sub(1)?)?;
        last.iter().find(|wait| wait.session == session).map(|wait| self.polled(wait, now))
    }

    /// A question about a request has to find the statement that the poll saw.
    fn polled(&self, wait: &Wait, now: DateTime<Utc>) -> NativeRow {
        (self.as_polled)(self.waiting(wait, now))
    }

    fn waiting(&self, wait: &Wait, now: DateTime<Utc>) -> NativeRow {
        let request = census_row(wait.session, Some(0), "Running");
        let request = if wait.kind == COMPILE_QUEUE {
            with(&without_statement(&request), &[("sql_handle", text("02AB"))])
        } else if wait.has_statement {
            let work = self.work.map(|of| format!("{:016X}", of(wait.session)));
            let hash = text(work.clone().unwrap_or_else(|| format!("{:016X}", wait.session)));
            with(&request, &[("query_hash", hash), ("request_plan_hash", work.map_or(Val::Null, text))])
        } else {
            awaiting_command(&request)
        };
        let began = self.first_census.unwrap() - TimeDelta::milliseconds(wait.ms);
        let ms = Val::Int((now - began).num_milliseconds());
        let began = text(self.native(began));
        let (owner, login) = match wait.owner {
            Owner::Login => (NAMED, Some(self.since)),
            Owner::Nobody => (0, None),
            Owner::LoginUnknown => (NAMED, None),
            Owner::EarlierLogin => (NAMED, Some(self.since - TimeDelta::hours(1))),
        };
        with(
            &self.row(&request, now),
            &[
                ("request_generation", began.clone()),
                ("transaction_start", began),
                ("elapsed_ms", ms.clone()),
                ("wait_type", text(wait.kind)),
                ("wait_resource", if wait.page.is_empty() { Val::Null } else { text(wait.page) }),
                ("wait_ms", ms),
                ("blocking_session_id", Val::Int(owner)),
                ("blocker_generation", login.map_or(Val::Null, |login| text(self.native(login)))),
                ("payload", text(CUSTOMER_TEXT)),
            ],
        )
    }

    fn answer(&mut self, talk: &mut Talk, sql: &str, parameters: &[SqlParameter], results: usize) -> Answered {
        std::mem::swap(&mut self.talk, talk);
        let answered = self.answered(sql, parameters, results);
        self.talk.before = sql.into();
        std::mem::swap(&mut self.talk, talk);
        answered
    }

    fn answered(&mut self, sql: &str, parameters: &[SqlParameter], results: usize) -> Answered {
        let now = clock::now();
        if self.away.is_some_and(|(from, until)| (from..until).contains(&now)) {
            self.talk.followup.clear();
            let nobody =
                culprit_model::Error::new(culprit_model::ErrorCode::ConnectionFailed, "nobody answers at this address");
            let why = culprit_model::ErrorDetail::CollectionStopped(CollectionStop::NoConnection);
            return Err(ScriptError::Source(nobody.with_detail(why)));
        }
        let script = self.scripts.iter().copied().find(|script| (script.asks)(&self.talk.before, sql));
        self.statements.push((sql.into(), parameters.len()));
        if self.refuses.is_some_and(|view| sql.contains(view)) || self.wants_a_role(sql) {
            if sql.contains("sys.dm_exec_query_profiles") {
                // The question how far a plan is goes on without this answer.
                self.talk.followup.pop_front();
            } else {
                // The read ends here, so what its script has left isn't for the next one.
                self.talk.followup.clear();
            }
            return Err(scripted::refusal(culprit_model::ErrorCode::PermissionDenied, 300));
        }
        if self.stalls.take_if(|stalls| stalls(sql, parameters, now)).is_some() {
            return Err(ScriptError::Stopped(CollectionStop::TimedOut));
        }
        // Each question asks at its end again who answers. A question whose request is gone, or one that the server refused a
        // part of, has replies left then, and none of them says that.
        let says_who_answers =
            |rows: &Vec<NativeRow>| rows.iter().any(|row| recorded_reads::cell(row, "local_epoch_visible").is_some());
        let is_left = matches!(self.talk.followup.front(), Some(Ok(rows)) if !says_who_answers(rows));
        if is_left && sql.contains("local_epoch_visible") {
            self.talk.followup.clear();
        }
        if self.talk.followup.is_empty()
            && let Some(script) = script
        {
            self.investigated.push((script.recipe, now));
            let replies = (script.answers)(self, parameters, now).into_iter();
            let replies = replies.filter(|reply| !self.says_it_by_itself(reply));
            self.talk.followup = replies.map(|rows| Ok(self.without_what_it_hides(rows?, now))).collect();
        }
        if sql.contains("/activity/row") && sql.contains("0 AS no_current_request") {
            self.find_writers(parameters, now);
        }
        if let Some(sets) = self.about_itself(sql, parameters, results, now) {
            return Ok(sets);
        }
        if self.talk.followup.is_empty() {
            let mut sets = Vec::new();
            // An instance can repeat both unparameterized checks before the database row in one final call.
            if results == 3 && AUTHORITY_CHECKS.iter().all(|check| sql.contains(*check)) {
                assert_ne!(self.edition, AZURE);
                assert_eq!(parameters, [SqlParameter::Integer(1)]);
                sets.extend(AUTHORITY_CHECKS.map(|check| self.unscripted(check, &[], now)));
            } else if let Some(recorded) = self.recorded(sql, parameters, results, now) {
                return Ok(recorded);
            }
            sets.push(self.unscripted(sql, parameters, now));
            return Ok(sets);
        }
        self.bring_forward(sql);
        let replies: std::result::Result<Vec<_>, _> =
            self.talk.followup.drain(..results.min(self.talk.followup.len())).collect();
        let sets = replies.inspect_err(|_| self.talk.followup.clear())?;
        let observed = |row: &NativeRow| self.row(row, now);
        Ok(sets.iter().map(|rows| rows.iter().map(observed).collect()).collect())
    }

    /// What a server of its own says about itself, its load and its tempdb in the middle of a question about a page. The
    /// scripts have the order of Azure SQL Database, and a server of its own is asked other things at other places.
    fn about_itself(
        &mut self,
        sql: &str,
        parameters: &[SqlParameter],
        results: usize,
        now: DateTime<Utc>,
    ) -> Option<Vec<Vec<NativeRow>>> {
        if self.edition == AZURE {
            return None;
        }
        if !sql.contains("AS tempdb_page_permission") {
            let is_load = !self.talk.followup.is_empty() && self.idle_load(sql, now).is_some();
            return is_load.then(|| vec![self.unscripted(sql, parameters, now)]);
        }
        let Some(SqlParameter::Text(files)) = parameters.last() else { panic!("{parameters:?}") };
        let files: Vec<_> = files.split_whitespace().map(|file| Some(file.parse().unwrap())).collect();
        let files = if files.is_empty() { vec![None] } else { files };
        let tempdb = files.into_iter().map(|file| self.row(&shared_tempdb::fixture::tempdb(file), now)).collect();
        if results == 1 {
            return Some(vec![tempdb]);
        }
        // The question ends with this and with who answers, in one call.
        assert_eq!((results, AUTHORITY_CHECKS.iter().all(|check| sql.contains(*check))), (4, true), "{sql}");
        self.talk.followup.clear();
        let [platform, start] = AUTHORITY_CHECKS.map(|check| self.unscripted(check, &[], now));
        let database = self.row(&with(&scripted::database_context(self.edition), &may_see_pages()), now);
        Some(vec![platform, start, vec![database], tempdb])
    }

    /// A server of its own is asked about a request and its page in another order than Azure SQL Database. So the next reply
    /// is the first one with what this statement asks for.
    fn bring_forward(&mut self, sql: &str) {
        let asked = ["target_database_id", "checked_session_id"];
        let Some(column) = asked.into_iter().find(|column| sql.contains(&format!("AS {column}"))) else { return };
        let has_it = |row: &NativeRow| recorded_reads::cell(row, column).is_some();
        let fits = |reply: &Reply| reply.as_ref().is_ok_and(|rows| rows.iter().any(has_it));
        if self.edition != AZURE
            && let Some(at) = self.talk.followup.iter().position(fits)
        {
            let reply = self.talk.followup.remove(at).unwrap();
            self.talk.followup.push_front(reply);
        }
    }

    /// Whether this reply of a script is one that [`Self::about_itself`] gives.
    fn says_it_by_itself(&self, reply: &Reply) -> bool {
        let is_load = |row: &NativeRow| recorded_reads::cell(row, "avg_instance_cpu_percent").is_some();
        let who_answers = page_targets::context();
        let is_who_answers = |row: &NativeRow| row.columns().eq(who_answers.columns());
        let is_its_own = |rows: &Vec<NativeRow>| matches!(&rows[..], [row] if is_load(row) || is_who_answers(row));
        self.edition != AZURE && reply.as_ref().is_ok_and(is_its_own)
    }

    /// Whether the statement ends with an error, because the login has rights on its database alone. The question who
    /// answers gets an answer without the start.
    fn wants_a_role(&self, sql: &str) -> bool {
        let is_strict =
            self.runs_on.as_ref().is_some_and(|runs_on| !runs_on.shows_its_start && !runs_on.shows_the_rest);
        is_strict
            && !sql.contains("local_epoch_visible")
            && !scripted::recorded::elastic_pool::closed(sql).ends.is_empty()
    }

    /// What a healthy server answers to a read of the standard schedule. A test that has an hour or a deadlock says itself
    /// what the server knows of it.
    fn recorded(
        &mut self,
        sql: &str,
        parameters: &[SqlParameter],
        results: usize,
        now: DateTime<Utc>,
    ) -> Option<Vec<Vec<NativeRow>>> {
        let hours = self.hours.as_ref().and_then(|hours| hours.answer(sql, parameters, now));
        let deadlocks = self
            .deadlocks
            .as_deref()
            .and_then(|deadlocks| ScriptedDeadlock::answer(deadlocks, &self.database, sql, self.edition, now));
        if hours.or(deadlocks).is_some() {
            return None;
        }
        let sets = self.recorded.as_mut()?.answer(sql, parameters, results, now)?;
        let shown = |rows| match &self.reports {
            Some(reports) => reports(sql, rows, now),
            None => rows,
        };
        let sets = sets.into_iter().map(shown);
        let here = |row: &NativeRow| {
            // The samples of a recording are of different times. None can be newer than the server's clock.
            let live = self.row(row, now);
            let text_of = |row| match recorded_reads::cell(row, "sample_at") {
                Some(Val::Text(at)) => Some(at.clone()),
                _ => None,
            };
            let sampled = text_of(row).min(text_of(&live)).map(|at| ("sample_at", text(at)));
            with(&live, sampled.as_slice())
        };
        Some(sets.map(|rows| rows.iter().map(here).collect()).collect())
    }

    /// Query Store of a server that has recorded for weeks and has no query in the last hours.
    fn quiet_hours(&self) -> RecordedHours {
        RecordedHours {
            on_own_server: self.edition != AZURE,
            has_older: true,
            queries: vec![],
            first_ends: self.since,
            hours: vec![],
            shows_plans: true,
        }
    }

    /// What an idle server answers to the check of its load. `None` for any other statement.
    fn idle_load(&self, sql: &str, now: DateTime<Utc>) -> Option<NativeRow> {
        if sql.contains("scheduler_population_rows") {
            return Some(scripted::instance_pressure());
        }
        sql.contains("sys.dm_db_resource_stats").then(|| self.row(&scripted::catalog::pressure(), now))
    }

    /// The number of parameters tells these statements apart.
    fn unscripted(&mut self, sql: &str, parameters: &[SqlParameter], now: DateTime<Utc>) -> Vec<NativeRow> {
        if let Some(idle) = self.idle_load(sql, now) {
            self.load_checks.push(now);
            let load = vec![with(&idle, &self.load)];
            return match &self.reports {
                Some(reports) => reports(sql, load, now),
                None => load,
            };
        }
        let hour = self.hour.as_ref().and_then(|hour| hour.answer(sql, parameters, now));
        let hours = || self.hours.as_ref().and_then(|hours| hours.answer(sql, parameters, now));
        if let Some(rows) = hour.or_else(hours) {
            return rows;
        }
        let mut polled = self.chains.iter().filter(|chain| chain.seen_by < self.censuses);
        if let Some(rows) = polled.next_back().and_then(|chain| chain.recalled(sql, parameters, now)) {
            return rows;
        }
        let deadlocks = self.deadlocks.as_deref();
        if let Some(rows) =
            deadlocks.and_then(|deadlocks| ScriptedDeadlock::answer(deadlocks, &self.database, sql, self.edition, now))
        {
            return rows;
        }
        if self.recorded.is_some()
            && let Some(rows) = self.quiet_hours().answer(sql, parameters, now)
        {
            return rows;
        }
        if let Some(rows) = query_memory::fixture::nobody(sql).or_else(|| memory::fixture::asked_columns(sql)) {
            return rows;
        }
        // The wait was over, so this asks only what its page belongs to.
        if let Some((database, page)) = lone_page(sql, parameters) {
            let owner = if database == TEMPDB { system_table_of_tempdb() } else { vec![] };
            return vec![with(&self.row(&page_targets::header(0, page), now), &owner)];
        }
        let context = self.row(&scripted::database_context(self.edition), now);
        match parameters.len() {
            0 if sql.contains("AS started_at_ticks") => vec![scripted::instance_epoch(self.started)],
            // Which database this is, for a read that isn't about a running session.
            0 if sql.contains("sys.dm_user_db_resource_governance") => vec![context],
            // A question about a plan goes on after a refused statement, and then its script is gone.
            0 if sql == Detail::ThreadProfiles.query() => vec![self.row(&profile::layout(true, true), now)],
            0 if sql == RECORDING_SQL => {
                vec![NativeRow::of(&[("actual_state_desc", text("READ_WRITE"))])]
            }
            0 => {
                let proof = self.recorded.as_mut().and_then(|recorded| recorded.proof(sql, parameters));
                let proof = proof.unwrap_or_else(|| vec![scripted::metadata_of(self.edition)]);
                proof.iter().map(|row| self.row(row, now)).collect()
            }
            // The question about a page ends with the texts of everybody who waited for it.
            1 if sql == statement_texts::query() => texts(parameters),
            asked if asked == statement_texts::MAX_TEXTS + 1 => texts_by_handle(parameters),
            1 if self.chains_last && sql.contains("AS checked_session_id") => {
                let [SqlParameter::Text(asked)] = parameters else { panic!("{parameters:?}") };
                let number = |row: &str, name: &str| attribute(row, name).unwrap().parse::<i64>().unwrap();
                let checked = |row: &str| {
                    let found = self.in_the_chain(number(row, "session"))?;
                    // The reader numbers its sessions by their place in the poll, and expects the same numbers back.
                    Some(self.row(&page_targets::participant(number(row, "ordinal") as usize, found), now))
                };
                asked.split("<row ").skip(1).filter_map(checked).collect()
            }
            1 if roster::fixture::asks_who_is_there(sql) => {
                self.seen = self.everybody(sql.contains("idle_connection_scope"), now);
                vec![roster::fixture::of(&self.seen)]
            }
            // A server of its own is also asked what the blockers run, which only a row that still waits answers.
            3 | 4 if matches!(parameters[2], SqlParameter::Text(_)) => std::mem::take(&mut self.seen),
            // Nobody waits for a page. Whoever may not see the tasks names the requests that were asked about.
            1 | 4 if !matches!(parameters.get(1), Some(SqlParameter::Integer(_))) => {
                vec![self.row(&with(&context, &may_see_pages()), now)]
            }
            4 => {
                self.page_questions += 1;
                let [_, SqlParameter::Integer(session), _, _] = parameters else { panic!("{parameters:?}") };
                let last =
                    self.waits.get(self.censuses - 1).into_iter().flatten().find(|wait| wait.session == *session);
                let alone = last.filter(|wait| wait.ms >= LASTING_MS);
                let alone = alone.map(|wait| (wait.kind, wait.page, self.polled(wait, now)));
                let Some((kind, page, waiting)) = alone.or_else(|| self.waits_for_a_page_in_the_chain(*session, now))
                else {
                    return vec![with(&context, &[("session_id", Val::Null)])];
                };
                let columns = waiting.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
                let row = with(&page_targets::page_wait(*session, kind, page), &columns);
                if page.is_empty() {
                    // The request goes on without the page, so nobody asks what the page is.
                    return vec![row];
                }
                let mut replies = page_targets::coordinator_replies(vec![row]).into_iter();
                let focused = replies.nth(2).unwrap().unwrap();
                self.talk.followup = replies.filter(|reply| !self.says_it_by_itself(reply)).collect();
                focused
            }
            _ => panic!("nobody expected {sql}"),
        }
    }

    /// Everybody whom a poll sees, or the question about a chain. Whoever asks picks from them, and the next statement
    /// is about those.
    fn everybody(&mut self, is_poll: bool, now: DateTime<Utc>) -> Vec<NativeRow> {
        if !is_poll && self.chains_last && !self.chained.is_empty() {
            return self.chained.iter().map(|row| self.row(row, now)).collect();
        }
        let named = self.row(&census_row(NAMED, None, "Sleeping"), now);
        if !is_poll {
            // By then the sessions of the chain are gone.
            return vec![named];
        }
        if self.hour.is_some() {
            self.first_census = None;
        }
        self.first_census.get_or_insert(now);
        let waits = self.waits.get(self.censuses).map_or(&[][..], Vec::as_slice);
        let chained = self.chains.iter().filter(|chain| chain.seen_by == self.censuses);
        let chained = chained.flat_map(|chain| chain.rows(self, now)).collect::<Vec<_>>();
        let rows = waits.iter().map(|wait| self.waiting(wait, now)).chain([named]).chain(chained.clone());
        let rows = rows.map(self.as_polled).map(|row| self.listed(row)).collect();
        self.chained = chained;
        self.censuses += 1;
        self.polled_at.push(now);
        rows
    }

    /// A request as the server shows it to somebody who watches all its databases: it counts whatever database it works in.
    pub(super) fn listed(&self, row: NativeRow) -> NativeRow {
        if self.watched == CollectionSubject::Database {
            return row;
        }
        with(&row, &[("scope_basis", Val::Int(ANY_DATABASE))])
    }

    /// The requests that may write to a page are those of the last poll. The reader asks in the middle of its question
    /// about the page, so the answers about them come before the rest of that one.
    fn find_writers(&mut self, parameters: &[SqlParameter], now: DateTime<Utc>) {
        let ended = |session| {
            let row = census_row(session, Some(0), "Running");
            NativeRow::of(&row.columns().map(|(name, _)| (name, Val::Null)).collect::<Vec<_>>())
        };
        let requests =
            sessions(parameters).into_iter().map(|session| self.found(session, now).unwrap_or_else(|| ended(session)));
        let requests = requests.collect::<Vec<_>>();
        for reply in page_targets::writer_checks(&requests, &self.database).into_iter().rev() {
            self.talk.followup.push_front(Ok(reply));
        }
    }

    /// A session of the chain that the last poll found, as the server shows it now.
    pub(super) fn of_the_chain(&self, session: i64, now: DateTime<Utc>) -> Option<NativeRow> {
        self.in_the_chain(session).map(|row| self.row(row, now))
    }

    /// The kind of its wait, the page and its row, if this session of the chain waits for a page.
    fn waits_for_a_page_in_the_chain(
        &self,
        session: i64,
        now: DateTime<Utc>,
    ) -> Option<(&'static str, &'static str, NativeRow)> {
        let mut members = self.chains.iter().flat_map(|chain| &chain.members);
        let member = members.find(|member| member.session == session && self.chains_last)?;
        let State::WaitsFor { kind, resource, .. } = member.state else { return None };
        kind.starts_with("PAGE").then(|| Some((kind, resource, self.of_the_chain(session, now)?)))?
    }

    fn in_the_chain(&self, session: i64) -> Option<&NativeRow> {
        let id = Val::Int(session);
        self.chained.iter().find(|row| row.columns().any(|(name, value)| name == "session_id" && *value == id))
    }

    /// How often somebody asked for the counters of the hour.
    pub(super) fn reads_of_the_hour(&self) -> usize {
        self.statements.iter().filter(|(sql, _)| ClosingHour::is_counted_by(sql)).count()
    }
}

#[test]
fn the_final_instance_check_proves_the_same_process_and_database_in_one_call() {
    use culprit_mssql::{activity::reads::IdentityDetail, local_source, row::integer};

    let mut server = Server::new("stock", vec![]);
    server.edition = ENTERPRISE;
    server.started = 321;
    let [identity, epoch] = AUTHORITY_CHECKS;
    let database = local_source::query(IdentityDetail::Endpoint, local_source::Detail::Authority);
    let proof = format!("{identity};\n{epoch};\n{database}");
    let sets = server.answer(&mut Talk::default(), &proof, &[SqlParameter::Integer(1)], 3).unwrap();
    assert_eq!(server.statements, [(proof, 1)]);
    let [platform, start, context] = sets.as_slice() else { panic!("{sets:?}") };
    assert_eq!(integer(&platform[0], "edition").unwrap(), ENTERPRISE);
    assert_eq!(integer(&start[0], "started_at_ticks").unwrap(), server.started);
    assert_eq!(context[0].string("catalog_database_name"), "stock");
}

/// The sessions that a question names.
fn sessions(parameters: &[SqlParameter]) -> Vec<i64> {
    let [SqlParameter::Text(selected)] = parameters else { panic!("{parameters:?}") };
    selected.split("session=\"").skip(1).map(|row| row.split('"').next().unwrap().parse().unwrap()).collect()
}

/// The database and the number of the page that a question names.
fn lone_page(sql: &str, parameters: &[SqlParameter]) -> Option<(i64, i64)> {
    let [SqlParameter::Text(asked)] = parameters else { return None };
    if !sql.contains("sys.dm_db_page_info(") {
        return None;
    }
    let mut numbers = asked.split_whitespace().map(|number| number.parse().unwrap());
    numbers.next().zip(numbers.nth(1))
}

/// The server finds no such request. Its row has the place of the question and what every row says about the server.
pub(super) fn over(row: &NativeRow) -> Vec<Reply> {
    let of_the_server = [
        "ordinal",
        "observed_at",
        "native_observed_at",
        "updateability",
        "edition",
        "major",
        "server_version",
        "compatibility_level",
        "replica_id",
        "reader_login",
        "reader_user",
        "database_wide",
        "database_name",
        "database_edition",
        "incarnation",
        "physical_incarnation",
        "request_page_server_read_capability",
        "task_visibility",
        "waits_listed",
    ];
    let nothing = |(name, value)| if of_the_server.contains(&name) { (name, value) } else { (name, Val::Null) };
    vec![Ok(vec![NativeRow::of(&columns(row).into_iter().map(nothing).collect::<Vec<_>>())])]
}

/// What the server says about the rights of a login that may see every page and every task.
pub(super) fn may_see_pages() -> [(&'static str, Val); 5] {
    [
        ("page_info_available", Val::Int(1)),
        ("page_permission", Val::Int(1)),
        ("task_visibility", Val::Bool(true)),
        ("task_space_permission", Val::Int(1)),
        ("waits_listed", Val::Bool(true)),
    ]
}

/// What a page of tempdb belongs to, as far as every login may see it.
fn system_table_of_tempdb() -> Vec<(&'static str, Val)> {
    let number = |name| (name, Val::Int(TEMPDB));
    let name = |name, value: &str| (name, text(value));
    vec![
        number("target_database_id"),
        number("database_id"),
        name("schema_name", "sys"),
        name("object_name", "sysobjvalues"),
        name("index_name", "clst"),
    ]
}

/// SQL Server still has every text.
fn texts(parameters: &[SqlParameter]) -> Vec<NativeRow> {
    let [SqlParameter::Text(wanted)] = parameters else { panic!("{parameters:?}") };
    let ordinal = |wanted: &str| attribute(wanted, "ordinal").unwrap().parse().unwrap();
    wanted.split("<text ").skip(1).map(|wanted| details(ordinal(wanted), CUSTOMER_TEXT)).collect()
}

/// The same for a question that has a parameter for each text. The last one names the modules among them.
fn texts_by_handle(parameters: &[SqlParameter]) -> Vec<NativeRow> {
    let (_, wanted) = parameters.split_last().unwrap();
    let wanted = (0..).zip(wanted).filter(|(_, text)| matches!(text, SqlParameter::Text(_)));
    wanted.map(|(ordinal, _)| details(ordinal, CUSTOMER_TEXT)).collect()
}

type Servers = Arc<Mutex<BTreeMap<String, Server>>>;

/// The installed SQL Server reader with its own recipes and safety rules. Of the baseline it has the activity poll, and
/// Query Store if a server has an hour of it.
fn installed(servers: &Servers) -> ProviderRegistration {
    let hour = servers.lock().unwrap().values().any(|server| server.hour.is_some() || server.hours.is_some());
    let deadlocks = servers.lock().unwrap().values().any(|server| server.deadlocks.is_some());
    let is_standard = servers.lock().unwrap().values().any(|server| server.recorded.is_some());
    let servers = servers.clone();
    let factory = move |connection: &ConnectionSpec, _: crate::ProviderReadContext| {
        let database = connection.database.clone().unwrap();
        let to_copy = connection.options.get("applicationIntent").is_some_and(|intent| intent == "ReadOnly");
        let (servers, server) = (servers.clone(), if to_copy { database + COPY } else { database });
        let connects: scripted::ConnectionHandler = Arc::new(move || {
            let (servers, server, talk) = (servers.clone(), server.clone(), Mutex::new(Talk::default()));
            Arc::new(move |sql, parameters, limits| {
                let (mut servers, mut talk) = (servers.lock().unwrap(), talk.lock().unwrap());
                (servers.get_mut(&server).unwrap().answer(&mut talk, sql, parameters, limits.len()), None)
            })
        });
        let provider = scripted::connected_provider("fixture.invalid", 1433, connects)?;
        Ok(culprit_provider_roster::mssql::test_support::bind(provider))
    };
    if is_standard {
        return with_every_read(Arc::new(factory));
    }
    registration(Arc::new(factory), hour, deadlocks)
}

/// SQL Server's own registration, with everything on the schedule that a collector reads by itself.
fn with_every_read(factory: crate::ProviderFactory) -> ProviderRegistration {
    ProviderRegistration::declared_with(culprit_provider_roster::mssql::declaration(), factory).unwrap()
}

/// The reads of SQL Server's own registration, with only these on the schedule.
fn registration(factory: crate::ProviderFactory, hour: bool, deadlocks: bool) -> ProviderRegistration {
    let polled = move |selector: &RecipeSelector| match selector {
        RecipeSelector::Collection(TelemetryCollection::Activity) => true,
        RecipeSelector::Collection(TelemetryCollection::QueryHistory) => hour,
        RecipeSelector::Collection(TelemetryCollection::DeadlockHistory) => deadlocks,
        _ => false,
    };
    let mut declared = culprit_provider_roster::mssql::declaration();
    declared.recipes.retain(|recipe| !recipe.purpose.serves(RecipePurpose::Baseline) || polled(&recipe.selector));
    ProviderRegistration::declared_with(declared, factory).unwrap()
}

/// A row as the warehouse gets it, by the names of its columns.
pub(super) type Row = Map<String, Value>;

pub(super) fn string<'a>(row: &'a Row, column: &str) -> &'a str {
    row[column].as_str().unwrap()
}

/// The warehouse keeps lists and objects as text.
pub(super) fn parsed(row: &Row, column: &str) -> Value {
    serde_json::from_str(string(row, column)).unwrap()
}

/// What a participant was at any time.
pub(super) fn roles(participant: &Value) -> Vec<&str> {
    let times = participant["roles"].as_array().unwrap().iter();
    times.flat_map(|at| at["roles"].as_array().unwrap()).map(|role| role.as_str().unwrap()).collect()
}

/// All sentences of a revision about its cause.
pub(super) fn claims(revision: &Row) -> String {
    let claims = parsed(revision, "Claims");
    let said = claims.as_array().unwrap().iter().map(|claim| claim["text"].as_str().unwrap());
    said.collect::<Vec<_>>().join(" ")
}

/// The session that the others wait for keeps its transaction open since its last request. Without one it can't have a
/// lock on a row or a table.
pub(super) fn with_open_transaction(row: NativeRow) -> NativeRow {
    let columns = row.columns().map(|(name, value)| (name, value.clone())).collect::<BTreeMap<_, _>>();
    if columns["session_id"] != Val::Int(NAMED) {
        return row;
    }
    let open = [
        ("open_transaction_count", Val::Int(1)),
        ("transaction_id", Val::Int(TRANSACTION)),
        ("transaction_start", columns["last_request_start"].clone()),
        ("transaction_opened_by_user", Val::Bool(true)),
    ];
    with(&row, &open)
}

/// What the answer says that it doesn't know.
pub(super) fn unknown(revision: &Row) -> Vec<String> {
    serde_json::from_value(parsed(revision, "Details")["entry"]["reasons"].clone()).unwrap()
}

pub(super) struct Collector {
    pub(super) config: CollectorConfig,
    pub(super) runtime: CollectorRuntime,
    pub(super) archive: Archive,
    pub(super) local: OpenAdapters<Workspace>,
    pub(super) servers: Servers,
    pub(super) warehouse: Warehouse,
    pub(super) log: Samples,
    /// Everything that the service told its log, in all processes. With a port of its own also what `/ready` said at the
    /// end of each.
    pub(super) told: Mutex<String>,
    has_every_read: bool,
    _root: tempfile::TempDir,
}

impl Collector {
    pub(super) async fn new(servers: Vec<Server>) -> Self {
        Self::with(servers.into_iter().map(|server| (server, "west")).collect(), None).await
    }

    /// Each server with its pool. The warehouse can batch, for the first time and be done after the second.
    pub(super) async fn with(servers: Vec<(Server, &str)>, batching: Option<(Duration, Duration)>) -> Self {
        let databases = servers.iter().map(|(server, pool)| (server.connection.clone(), *pool)).collect::<Vec<_>>();
        let databases = databases.iter().map(|(database, pool)| (database.as_str(), *pool)).collect::<Vec<_>>();
        let servers: BTreeMap<_, _> =
            servers.into_iter().map(|(server, _)| (server.connection.clone(), server)).collect();
        let watched: Vec<_> = databases.iter().map(|(server, _)| servers[*server].watched.clone()).collect();
        let servers = Arc::new(Mutex::new(servers));
        let mut collector = Self::reading(&databases, installed(&servers), servers, batching).await;
        for (target, watched) in collector.config.inventory.targets.iter_mut().zip(watched) {
            target.subject = watched;
        }
        collector
    }

    /// For a test in which hours have to pass and no poll sees anything. The standard policy polls every minute.
    pub(super) fn polling_every(mut self, seconds: u32) -> Self {
        let polls = ScheduledCollection::Activity { policy: ActivityPolicy::default() };
        // Questions about what a poll saw get no more than its budget, so it is the usual one.
        let budget = culprit_protocol::TelemetryCollection::<()>::Activity.standard_budget();
        let polls = FleetSchedule { budget, ..schedule("mssql.activity", seconds, polls) };
        self.config.inventory.targets.iter_mut().for_each(|target| target.schedules.push(polls.clone()));
        self
    }

    /// Fails if this collector asks anything that a user who configures nothing doesn't get, or leaves something out.
    pub(super) fn has_the_schedule_of_a_user(&self) {
        assert!(self.has_every_read, "this test has taken reads out of the engine's declaration");
        let MonitoringPolicy::Standard { budget } = &self.config.monitoring else {
            panic!("nobody schedules anything")
        };
        assert_eq!(*budget, None, "this test has a budget of its own");
        let own = self.config.inventory.targets.iter().flat_map(|target| &target.schedules);
        assert_eq!(
            own.map(|schedule| schedule.id.as_str()).collect::<Vec<_>>(),
            [""; 0],
            "this test has a schedule of its own"
        );
    }

    /// The log that this server writes into a folder, as the operator's guide says to configure it. If this connection reads
    /// one database, `server` gets a target of its own on it, only for the log.
    pub(super) fn follows(
        &mut self,
        connection: &str,
        server: Option<&CollectionSubject>,
        schedule_id: &str,
        folder: &Path,
        decoder: Decoder,
    ) {
        let targets = &mut self.config.inventory.targets;
        let mut at = targets.iter().position(|target| target.connection == connection).unwrap();
        if let Some(server) = server {
            let target =
                FleetTarget { id: format!("{connection}-log"), subject: server.clone(), ..targets[at].clone() };
            at = targets.len();
            targets.push(target);
        }
        let collection = ScheduledCollection::Snapshot { dataset: SnapshotDataset::NativeFailures };
        targets[at].schedules.push(schedule(schedule_id, 60, collection));
        let target = targets[at].id.clone();
        let files = LogFiles::Folder(LogFolder { path: folder.into(), names: "server-*.log".into() });
        self.config.file_feeds.push(FileFeedConfig { target, stream: "log".into(), files, decoder });
    }

    /// The same collector with the driver of a real SQL Server. Nothing here says what the server answers. By itself it only
    /// polls.
    #[cfg(feature = "mssql-native-tests")]
    pub(super) async fn of_a_real_server(database: &str, connection: ConnectionSpec) -> Self {
        Self::at_a_real_server(database, connection, |factory| registration(factory, false, false)).await
    }

    /// And with everything that the collector of a user reads by itself.
    #[cfg(feature = "mssql-native-tests")]
    pub(super) async fn with_every_read_of_a_real_server(database: &str, connection: ConnectionSpec) -> Self {
        Self::at_a_real_server(database, connection, with_every_read).await
    }

    #[cfg(feature = "mssql-native-tests")]
    async fn at_a_real_server(
        database: &str,
        connection: ConnectionSpec,
        registered: impl FnOnce(crate::ProviderFactory) -> ProviderRegistration,
    ) -> Self {
        let factory = move |_: &ConnectionSpec, _: crate::ProviderReadContext| {
            Ok(culprit_provider_roster::mssql::test_support::bind(culprit_mssql_provider::MssqlProvider::new(
                &connection,
            )?))
        };
        Self::reading(&[(database, "west")], registered(Arc::new(factory)), Servers::default(), None).await
    }

    /// A collector of the engine that `source` reads. The caller says in the store of connections where its servers are.
    pub(super) async fn at_servers(databases: &[(&str, &str)], source: ProviderRegistration) -> Self {
        Self::reading(databases, source, Servers::default(), None).await
    }

    async fn reading(
        databases: &[(&str, &str)],
        source: ProviderRegistration,
        servers: Servers,
        batching: Option<(Duration, Duration)>,
    ) -> Self {
        let installed = crate::registry::declared(source.engine()).unwrap();
        let is_approved = |selector: &RecipeSelector| {
            installed.recipes.iter().any(|read| read.is_approved_baseline() && read.selector == *selector)
        };
        let has = |recipe: &RecipeDescriptor| {
            source.telemetry_recipes().contains(recipe)
                && source.supports_profile_source(&recipe.selector) == is_approved(&recipe.selector)
        };
        let has_every_read = installed.recipes.iter().all(has);
        let (root, archive) = (tempfile::tempdir().unwrap(), Archive::default());
        let placeholder = schedule("activity", 60, ScheduledCollection::Activity { policy: ActivityPolicy::default() });
        let mut config = shard::config(root.path(), databases, &[placeholder]);
        // The policy that a new collector has, not a schedule of this test.
        config.inventory.targets.iter_mut().for_each(|target| target.schedules.clear());
        config.monitoring = MonitoringPolicy::default();
        culprit_admission::durable_fs::skip_the_disk();
        let mut warehouse = Warehouse::at(root.path());
        if let Some((window, ingestion)) = batching {
            let TargetConfig::Adx(culprit_store_adx::write::WriteOptions { delivery, .. }) = &mut config.target else {
                panic!("the fixture delivers to ADX")
            };
            delivery.batching_window_seconds = Some(window.as_secs().try_into().unwrap());
            warehouse = warehouse.with_windows(window, ingestion);
        }
        let runtime = CollectorRuntime::empty(Arc::new(culprit_portable_roster::builtin_roster()))
            .with_recovery_provider(Arc::new(ExternalRecovery::new(archive.clone())))
            .unwrap()
            .with_provider(source.engine().clone(), source)
            .unwrap()
            .with_credentials(Arc::new(super::collection::LocalProfiles::slow_warehouse(Duration::from_secs(20))))
            .unwrap()
            .with_sink(warehouse.sink());
        let local = ConfiguredAdapters::new(&config, SourceMode::DeliveryOnly, &runtime)
            .unwrap()
            .open(RecoveryStart::Initialize)
            .await
            .unwrap();
        let (log, told) = (Samples::default(), Mutex::default());
        Self { config, runtime, archive, local, servers, warehouse, log, told, has_every_read, _root: root }
    }

    /// Stops as soon as the collector has this many polls of every database and one sample more.
    pub(super) async fn polls(&self, times: usize) {
        self.process(self.and_one_sample(|servers| servers.values().all(|server| server.censuses >= times))).await;
    }

    /// The same for one of several.
    pub(super) async fn polls_of(&self, database: &str, times: usize) {
        self.process(self.and_one_sample(|servers| servers[database].censuses >= times)).await;
    }

    /// The same, and the answers from each of these databases too, by the recipes that bring them. It doesn't wait for an
    /// answer any longer than for `at_most` polls, so a question that nobody asks fails its test and doesn't hold it up.
    pub(super) async fn polls_and_answers(&self, times: usize, answers: &[(&str, &[&str])], at_most: usize) {
        let reached = |servers: &BTreeMap<String, Server>| {
            let polled = |times| servers.values().all(|server| server.censuses >= times);
            let has = |(database, recipes): &(&str, &[&str])| {
                let wanted = |recipe: &&str| recipes.iter().filter(|one| *one == recipe).count();
                recipes.iter().all(|recipe| self.log.ended(database, |ended| ended == *recipe) >= wanted(recipe))
            };
            polled(at_most) || polled(times) && answers.iter().all(has)
        };
        let mut reached = self.and_one_sample(reached);
        self.process(|servers| reached(servers) && self.asks_nothing(servers)).await;
    }

    /// Stops as soon as the collector has the answer of this database to this question.
    pub(super) async fn has_answer(&self, database: &str, recipe: &str) {
        let has_answer = || self.log.ended(database, |ended| ended == recipe) > 0;
        self.process(|servers| has_answer() && self.asks_nothing(servers)).await;
    }

    /// False between a scripted question and its answer. The next process would ask such a question again, and nobody
    /// could tell that from a question that is asked twice for no reason.
    fn asks_nothing(&self, servers: &BTreeMap<String, Server>) -> bool {
        servers.values().all(|server| self.answers(server) >= server.investigated.len())
    }

    /// How many scripted questions about this database have their answer. Each script names its recipe as the collector does.
    fn answers(&self, server: &Server) -> usize {
        self.log.ended(&server.connection, |ended| server.scripts.iter().any(|script| script.recipe == ended))
    }

    /// True from the first sample on that came after this was true.
    fn and_one_sample(
        &self,
        reached: impl Fn(&BTreeMap<String, Server>) -> bool,
    ) -> impl FnMut(&BTreeMap<String, Server>) -> bool {
        let taken = || self.log.taken.lock().unwrap().values().map(Vec::len).sum::<usize>();
        let mut before = None;
        move |servers| match before {
            Some(before) => taken() > before,
            None => {
                before = reached(servers).then(taken);
                false
            }
        }
    }

    /// One process, from its start until this is true.
    async fn process(&self, mut reached: impl FnMut(&BTreeMap<String, Server>) -> bool) {
        let mut reached = || reached(&self.servers.lock().unwrap());
        let script = async {
            while !reached() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if self.config.health_listen.port() != 0 {
                let ready = shard::get(self.config.health_listen, "/ready").await.unwrap();
                self.told.lock().unwrap().push_str(&ready);
            }
        };
        shard::during(&self.runtime, &self.config, &self.written_down(), script).await;
    }

    fn written_down(&self) -> WrittenDown<'_, Samples> {
        WrittenDown { log: &self.log, text: &self.told }
    }

    /// Runs until there are this many samples of the one database. Polls and answers both count.
    #[cfg(feature = "mssql-native-tests")]
    pub(super) async fn samples(&self, times: usize) {
        let taken = || self.log.taken.lock().unwrap().values().map(Vec::len).sum::<usize>();
        let script = async {
            while taken() < times {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        };
        shard::during(&self.runtime, &self.config, &self.written_down(), script).await;
    }

    /// Runs until this many more reads with this recipe have ended for the database.
    #[cfg(feature = "mssql-native-tests")]
    pub(super) async fn has_more(&self, database: &str, recipe: &str, times: usize) {
        let ended = || self.log.ended(database, |ended| ended == recipe);
        let enough = ended() + times;
        self.process(|_| ended() >= enough).await;
    }

    /// One process, for as long as this lasts. A collector that starts again has to find the way to its server again.
    #[cfg(feature = "mssql-native-tests")]
    pub(super) async fn works_during<T>(&self, script: impl Future<Output = T>) -> T {
        shard::during(&self.runtime, &self.config, &self.written_down(), script).await
    }

    /// Nothing may get lost on the way. The collector goes on without a step or an answer that breaks a rule, and without
    /// a capture that the archive refuses, so nothing else would fail a simulation then.
    pub(super) async fn delivers_the_rest(&self) {
        shard::everything_is_delivered(&self.runtime, &self.config, &self.written_down()).await;
        let refused = self.log.refused.lock().unwrap().clone();
        assert!(refused.is_empty(), "a diagnosis or one of its questions failed: {refused:#?}");
        let set_aside = self.log.quarantined.lock().unwrap().clone();
        assert!(set_aside.is_empty(), "the archive refused {set_aside:#?}");
    }

    /// What `outbox status` tells of the queue.
    pub(super) async fn queue(&self) -> culprit_core::telemetry::OutboxStatus {
        let queue = Outbox::inspect(&self.config.state.join("outbox"), 100, None).await.unwrap();
        assert_eq!(queue.next_cursor, None);
        queue
    }

    /// The captures that are still on the collector's own disk.
    pub(super) async fn local_copies(&self) -> BTreeSet<String> {
        self.queue().await.entries.into_iter().map(|entry| entry.capture.observation_id).collect()
    }

    /// Every page about the last hours, in order, as the product reads them.
    pub(super) async fn told_about(&self, database: &str, hours: i64) -> Vec<WarehouseWindowReport> {
        product_read::told_about(&self.reader().await, database, hours).await
    }

    /// Reads what the archive has now.
    pub(super) async fn reader(&self) -> crate::evidence::EvidenceService {
        product_read::reader(&self.local.recovery, Arc::new(self.archive.clone())).await
    }

    /// The same captures as the archive has them. It has all of them, so it refused none.
    pub(super) async fn archived_copies(&self) -> Vec<RangeManifest> {
        let copies = self.local_copies().await;
        let mut archived = self.local.recovery.committed_ranges().await.unwrap();
        archived.retain(|range| copies.contains(&range.capture.observation_id));
        assert_eq!(archived.len(), copies.len(), "the archive has all of them");
        archived
    }

    /// The polls among them. Everything else can stay for the answers to come, such as the newest hour of Query Store
    /// and the last few reads that have the SQL of a statement.
    pub(super) async fn local_polls(&self) -> Vec<String> {
        let is_poll = |range: &RangeManifest| {
            matches!(range.source.observation, SourceObservation::Activity { .. }) && range.investigation.is_none()
        };
        let archived = self.archived_copies().await.into_iter();
        archived.filter(is_poll).map(|range| range.capture.observation_id).collect()
    }

    /// What the warehouse gets, read back from the archive.
    pub(super) async fn delivered(&self) -> Delivered {
        let catalog = LogicalCatalog::new().unwrap();
        let mut delivered = Delivered::default();
        for range in self.local.recovery.committed_ranges().await.unwrap() {
            let range = reopen::<NativeRange>(&*self.local.recovery, &range.range_id).await.unwrap();
            for batch in &range.manifest().batches {
                let rows = match batch.stream {
                    TelemetryStream::ActivityObservations => &mut delivered.activity,
                    TelemetryStream::DerivedIncidents => &mut delivered.incidents,
                    TelemetryStream::DerivedFindings => &mut delivered.findings,
                    TelemetryStream::QueryRuntime => &mut delivered.runtime,
                    TelemetryStream::QueryWaits => &mut delivered.waited,
                    TelemetryStream::PlanDefinitions => &mut delivered.plans,
                    _ => continue,
                };
                let database = range.manifest().source.target.database().map(|target| target.database.clone());
                let (schema, mut ordinal) = (catalog.get(batch.stream).unwrap(), 0);
                let envelope = Envelope::committed(&range, &batch.batch_id).unwrap();
                let archive = &*self.local.recovery;
                let mut records = TypedRecoveryRecords::<ExportedRecord>::open(archive, batch).await.unwrap();
                while let Some(record) = records.next().await.unwrap() {
                    ordinal += 1;
                    let row = schema.project(&envelope.input(ordinal, &record).unwrap()).unwrap();
                    let mut row: Row = serde_json::from_slice(&schema.encode(&row).unwrap()).unwrap();
                    // The warehouse has the name in the list of ranges. A whole server has none.
                    row.insert("Database".into(), database.clone().into());
                    rows.push(row);
                }
            }
        }
        delivered
    }
}

#[derive(Default)]
pub(super) struct Delivered {
    pub(super) activity: Vec<Row>,
    pub(super) incidents: Vec<Row>,
    pub(super) findings: Vec<Row>,
    pub(super) runtime: Vec<Row>,
    pub(super) waited: Vec<Row>,
    pub(super) plans: Vec<Row>,
}

impl Delivered {
    pub(super) fn waits(&self, database: &str) -> Vec<&Row> {
        let waits = self.activity.iter().filter(|row| row["WaitType"].is_string());
        waits.filter(|row| string(row, "NativeDatabase") == database).collect()
    }

    /// The named session, as the same poll saw it.
    pub(super) fn sleeping(&self, waiting: &Row) -> &Row {
        let same = |row: &&Row| {
            row["ObservationId"] == waiting["ObservationId"] && string(row, "SessionId") == NAMED.to_string()
        };
        self.activity.iter().find(same).unwrap()
    }

    /// Every revision of every page wait, in order. A request that lasts gets other incidents too.
    pub(super) fn incidents(&self, database: &str) -> BTreeMap<&str, Vec<&Row>> {
        let mut incidents = self.all_incidents(database);
        incidents.retain(|_, revisions| string(revisions[0], "Title").starts_with("Page-wait"));
        incidents
    }

    /// Every revision of every incident, in order.
    pub(super) fn all_incidents(&self, connection: &str) -> BTreeMap<&str, Vec<&Row>> {
        let mut incidents = BTreeMap::<_, Vec<_>>::new();
        for row in self.incidents.iter().filter(|row| string(row, "ConnectionAlias") == connection) {
            incidents.entry(string(row, "EpisodeId")).or_default().push(row);
        }
        for revisions in incidents.values_mut() {
            revisions.sort_by_key(|row| string(row, "Revision").parse::<u32>().unwrap());
        }
        incidents
    }

    /// The recorded wait that this revision is about. Others can wait for the same thing, and only this one is what the
    /// incident began with. The same columns have to agree as in the warehouse.
    pub(super) fn affected(&self, revision: &Row) -> Option<&Row> {
        let participants = parsed(revision, "Participants");
        let participants = participants.as_array().unwrap();
        if participants.is_empty() {
            return None;
        }
        let first = parsed(revision, "Details")["entry"]["evidence"][0]["reference"].clone();
        let saw = |one: &&Value| one["sightings"].as_array().unwrap().iter().any(|seen| seen["evidence"] == first);
        let own = participants.iter().find(saw).unwrap_or_else(|| panic!("nobody is behind {first}"));
        assert!(roles(own).contains(&"affected"), "{own}");
        let link = &first;
        assert_eq!(link["stream"], "activity-observations");
        let (capture, manifest) = (&link["capture"], &link["manifest_sha256"]);
        let inputs = parsed(revision, "InputReferences");
        let received = |input: &Value| {
            let input = &input["capture"];
            (&input["capture"], &input["manifest_sha256"], &input["source_scope_id"])
                == (capture, manifest, &link["source_scope_id"])
        };
        assert!(inputs.as_array().unwrap().iter().any(received), "the analysis hasn't read what it links to");
        let mut linked = self.activity.iter().filter(|row| {
            row["ObservationId"] == capture["observation_id"]
                && row["BatchId"] == link["batch_id"]
                && row["RecordId"] == link["record_id"]
                && row["RowOrdinal"].as_u64().unwrap() == link["row_ordinal"].as_u64().unwrap() + 1
                && row["NativePayloadDigest"] == link["payload_sha256"]
                && row["SourceId"] == link["source_scope_id"]
                && row["RepresentationVersion"] == link["representation_version"]
        });
        let row = linked.next().expect("no delivered row is behind this link");
        assert!(linked.next().is_none());
        Some(row)
    }
}

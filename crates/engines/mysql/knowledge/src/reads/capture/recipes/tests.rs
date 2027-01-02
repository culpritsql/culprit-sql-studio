//! Every row runs against servers that answer by the text of a statement, so a row and its reader must agree on that text.
use super::*;
use crate::{
    activity::SOURCE as ACTIVITY,
    blocking_capture::BlockingCapture,
    conflict_losers::{ConflictRequest, ConflictTrace},
    frozen_capture::FrozenCapture,
    grants::{self, SHOW_GRANTS_SQL},
    innodb_transactions::{
        gaps::{self, EarlierPolls},
        lists::InnodbLists,
    },
    instance as identity, jobs as scheduler,
    lock_capture::{self, RowLockList, SelectedLockFamily},
    member_log::MemberLogRequest,
    operations::GROUP_LAYOUT,
    paged_capture::{MysqlSettingsFrame, MysqlSnapshotKind::StatementCounters},
    read_request::BlockingRequest,
    reads::{
        InstanceRead, InstanceVisitor, ReadKind,
        capture::{
            activity,
            blocking::{
                self,
                tests::{edge, only_numbers, row_edge, updating, waiter, without_the_list},
            },
            conflict_losers::ConflictLosersRead,
            database::{DatabaseQuery, ScheduledEvents},
            events::{DeadlockHistory, tests::STATUS},
            instance::InstanceQuery,
            member_log::MemberLog,
            paged::PagedRead,
            profile::{CaptureHost, CaptureProfile, check_release},
            progress::{self, test_support as request},
            replica_writers::ReplicaWritersRead,
            resources::offered,
            runtime_distributions::RuntimeDistributions,
        },
        native::{
            self,
            activity::{client_waits, payload, test_support as actor, unshown},
            galera::tests::status_rows,
            group_replication::tests as group,
            locks::metadata_context::tests::{endpoint, ticket},
            metadata::Metadata,
            scheduled_events::test_support as events,
            session_memory::tests as memory,
        },
        recorded,
        server_lists::{self, ServerLists},
        session::{
            QUERIES_WITH_VALUES, QueryRead, Rec, SESSION_SETUP_QUERIES, Scope, SessionHost, Target, Value,
            selected_columns::take_never_selected,
        },
        sources,
        testing::{Read, complete, server},
    },
    replica_writers, session_memory, thread_pool, workload,
};
use culprit_model::{Counter, Error, ErrorCode, NativeIdentity, coverage::WhyPartial, plan::DefinitionPayload};
use culprit_protocol::{
    CollectionStop, LocalResourceReadScope, NativeReadContext, QueryAllowance, RecipePurpose, SnapshotRecheck,
    SnapshotScope, SourceShutdown,
    activity::{
        ActivityBlockingStatus, ActivityWaitOwner, AnswerPart, MissingPart, MissingReason, PreviousRequest,
        TransactionWaitOwner,
    },
    list_parts::Took,
    request_work::RequestOrigin,
};
use std::{
    collections::BTreeSet,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

mod measured_cost;

const AT: &str = request::POINT;
const FIRST_SEEN_US: u64 = 1_500_000_000_000_000;
/// What is left of a question about a lock after the driver has set up its session.
const LOCK_QUERIES: u32 = blocking::MAX_QUERIES - SESSION_SETUP_QUERIES;
const VERSIONS: [&str; 9] = [
    "8.4.6",
    "11.8.9-MariaDB",
    "5.7.44",
    "10.6.18-MariaDB",
    "8.0.46",
    "10.6.24-MariaDB",
    "10.11.15-MariaDB",
    "9.7.1",
    "12.3.2-MariaDB",
];

#[derive(Clone, Copy, Default)]
struct Host {
    version: &'static str,
    instrumented: bool,
    profiled: bool,
    /// As on most replicas.
    read_only: bool,
    few_queries: bool,
    without_process: bool,
    /// The schema has more digests than a read lists, and the server takes long to go through them. It also has more tables
    /// than one statement asks for, and somebody creates another one during the read. More logins have changed rows or lost a
    /// conflict than a question names.
    large: bool,
    /// A transaction without a session has the row that somebody waits for.
    prepared_owner: bool,
    /// Whoever is in front of the request waits in `GET_LOCK()`, and the server doesn't list who has that lock.
    in_get_lock: bool,
    /// It lists only the metadata locks that somebody took since then.
    late_list: bool,
    /// Many wait for a row, and the server's list of the transactions doesn't have them all.
    short_list: bool,
    /// Somebody waits for a row, and the list has everybody who does.
    row_wait: bool,
    /// So many wait for a row that the server was told to do without its list.
    left_out: bool,
    /// A request has sent rows for a minute that its client doesn't take.
    waits_for_client: bool,
    /// The login may read the tables and see all sessions, but not what `performance_schema` says of them.
    hides_held: bool,
    /// Its `lower_case_table_names`. With 2 most of its lists have the names in lower case, and the catalog hasn't.
    names_case: u64,
    /// Whether an entry of its list of table locks says something that no server should, at the first look and the second.
    unread_lock: [bool; 2],
    /// Somebody runs a statement that the server can't show, so it refuses its own lists of the sessions and transactions.
    refuses_lists: bool,
}

/// Only the statement that leaves out the tables that a change holds has the first, and the ones that name the application
/// of a session have the second.
const FROM_INSTRUMENTS: [&str; 2] = ["held.its_name", "performance_schema.session_connect_attrs"];

impl Host {
    fn logins(&self, name: &str) -> impl Iterator<Item = Rec> {
        (0..if self.large { 9 } else { 1 }).map(move |number| named("login", format!("{name}{number}")))
    }

    /// Each case takes a branch that sends another statement.
    fn cases(version: &'static str) -> [Self; 22] {
        let usual = Self { version, instrumented: true, ..Default::default() };
        let refuses_lists = server_lists::may_be_refused(usual.flavor(), version);
        [
            usual,
            Self { profiled: true, ..usual },
            Self { instrumented: false, ..usual },
            Self { read_only: true, profiled: true, ..usual },
            Self { few_queries: true, ..usual },
            Self { without_process: true, ..usual },
            Self { large: true, ..usual },
            Self { prepared_owner: true, ..usual },
            Self { in_get_lock: true, ..usual },
            Self { in_get_lock: true, late_list: true, ..usual },
            Self { short_list: true, ..usual },
            Self { row_wait: true, ..usual },
            // MySQL 8 lists them without holding anybody up, so it's never told to do without.
            Self { left_out: usual.is_dear(), ..usual },
            Self { hides_held: true, ..usual },
            Self { hides_held: true, large: true, ..usual },
            Self { waits_for_client: true, ..usual },
            Self { waits_for_client: true, hides_held: true, ..usual },
            Self { names_case: 2, ..usual },
            Self { refuses_lists, ..usual },
            Self { refuses_lists, row_wait: true, profiled: true, ..usual },
            Self { refuses_lists, waits_for_client: true, ..usual },
            Self { refuses_lists, waits_for_client: true, hides_held: true, ..usual },
        ]
    }

    fn server(&self) -> Server<'static> {
        Server { flavor: self.flavor(), version: self.version }
    }

    /// Whether a list of InnoDB's locks holds everybody up on this server.
    fn is_dear(&self) -> bool {
        RowLockList::of(self.flavor(), self.version) == RowLockList::InnoDb
    }

    fn member(&self) -> &'static str {
        match self.flavor() {
            Flavor::Mysql => request::UUID,
            Flavor::Mariadb => request::UID,
        }
    }
}

impl CaptureProfile for Host {
    fn verify_metadata(&self, _: &Metadata) -> Result<()> {
        Ok(())
    }
    fn bind_native(&self, _: &NativeReadContext, _: Option<u64>) -> Result<()> {
        Ok(())
    }
    fn verify_final(&self, _: &NativeReadContext, _: Option<u64>) -> Result<()> {
        Ok(())
    }
}

impl CaptureHost for Host {
    fn profile(&self) -> Option<&dyn CaptureProfile> {
        self.profiled.then_some(self)
    }
    fn check_profile(&self) -> Result<()> {
        Ok(())
    }
}

impl SessionHost for Host {
    type Reader = Read;

    fn target(&self) -> Target<'_> {
        Target { host: "fixture.invalid", port: 3306, database: Some("shop") }
    }
    fn owner(&self) -> culprit_model::Engine {
        culprit_model::Roster::new([&culprit_mysql_portable::PROFILE], &[&crate::ID])
            .unwrap()
            .require(&crate::ID)
            .unwrap()
    }
    fn flavor(&self) -> Flavor {
        Flavor::of_version(self.version)
    }
    fn version(&self) -> Option<&str> {
        Some(self.version)
    }
    fn source_shutdown(&self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
    fn application(self: &Arc<Self>, _: Scope) -> Read {
        unreachable!("a declared read keeps the session it was given")
    }
    fn bounded(self: &Arc<Self>, _: CollectionBudget) -> Read {
        unreachable!("a declared read keeps the session it was given")
    }
}

struct Session {
    host: Host,
    sent: Vec<String>,
    /// How many reads came before this one.
    reads: u32,
    allowance: QueryAllowance,
    lists: ServerLists,
}

impl QueryRead for Session {
    fn connection_generation(&self) -> Option<u64> {
        Some(1)
    }
    async fn read(&mut self, sql: &str, parameters: Vec<Value>, _: usize) -> Result<Vec<Rec>> {
        self.send(sql, &parameters)?;
        if self.host.refuses_lists && self.lists.other_form(sql, &server_lists::refusal(), Instant::now()).is_some() {
            self.send(sql, &parameters)?;
        }
        Ok(self.answer(sql, &parameters)?.into_iter().map(|row| row.selected_by(sql)).collect())
    }
    async fn explain(&mut self, _: &str) -> Result<Option<Rec>> {
        unreachable!("a declared read never explains an application statement")
    }
    fn lists_are_refused(&self) -> bool {
        self.lists.are_refused()
    }
    fn queries_left(&self) -> u32 {
        self.allowance.left()
    }
    async fn until_innodb_looks_again(&mut self) -> Result<bool> {
        Ok(true)
    }
}

impl Session {
    fn new(host: Host) -> Self {
        Self::within(host, u32::MAX)
    }

    fn within(host: Host, queries: u32) -> Self {
        Self { host, sent: vec![], reads: 0, allowance: QueryAllowance::of(queries), lists: ServerLists::default() }
    }

    fn send(&mut self, sql: &str, values: &[Value]) -> Result<()> {
        self.allowance.charge(if values.is_empty() { 1 } else { QUERIES_WITH_VALUES })?;
        self.sent.push(sql.into());
        Ok(())
    }

    fn answer(&self, sql: &str, parameters: &[Value]) -> Result<Vec<Rec>> {
        let edges = |family| {
            lock_capture::selected_lock_query(self.host.flavor(), self.host.version, family, 1)
                .is_ok_and(|query| shape(&query) == shape(sql))
        };
        let clients = |applications| shape(sql) == shape(&client_waits::query(self.host.flavor(), applications));
        let without_list = self.host.in_get_lock && !self.host.late_list;
        let in_get_lock = |edge: Rec| edge.with_fields(&[("blocker_state", "User lock".into())]);
        Ok(match sql {
            lock_capture::METADATA_INSTRUMENT_SQL if without_list => vec![named("enabled", "NO")],
            SHOW_GRANTS_SQL => grants::test_support::answer(if self.host.without_process {
                "SELECT, EVENT"
            } else {
                "SELECT, EVENT, PROCESS"
            }),
            workload::DIGEST_COLUMNS_QUERY => {
                workload::known_digest_columns().into_iter().map(|name| named("name", name)).collect()
            }
            workload::STATEMENT_CONSUMERS_SQL => {
                ["global_instrumentation", "thread_instrumentation", "statements_digest", "events_statements_cpu"]
                    .map(enabled)
                    .into()
            }
            session_memory::CONSUMERS_SQL => memory::consumer_rows(true, true, true),
            GROUP_LAYOUT => group::layout(),
            crate::catalog::WARNINGS_SQL => vec![],
            // On MariaDB, such a table can also be a locked one, so the read asks for the warnings of the server.
            _ if sql.contains(" AS has_pk") => vec![self.point().with_fields(&[("has_pk", "0".into())])],
            _ if sql == crate::activity::consumers_query(false) => actor::consumers(true),
            _ if sql == crate::activity::consumers_query(true) => {
                actor::consumers(true).into_iter().chain([enabled("events_stages_current")]).collect()
            }
            _ if sql.contains(" AS took_us") => self.digests(),
            _ if sql == crate::galera::GaleraRead::Selected.query() => status_rows(),
            _ if sql == scheduler::layout_query() => scheduler::COLUMNS
                .iter()
                .map(|(name, date)| {
                    named("column_name", *name)
                        .with_fields(&[("data_type", if *date { "datetime" } else { "varchar" }.into())])
                })
                .collect(),
            _ if sql == scheduler::events_query(self.host.flavor()) => vec![events::empty().with_fields(&[
                ("source_connection_id", 90u64.into()),
                ("source_member", self.host.member().into()),
                ("observed_at", AT.into()),
            ])],
            _ if sql == session_memory::thread_query() => {
                vec![
                    memory::thread_row(120, Value::UInt(75), true, Value::UInt(1))
                        .with_fields(&[("observed_at", AT.into())]),
                ]
            }
            _ if sql == ConflictTrace::of(self.host.flavor()).query() => {
                self.host.logins("app").map(|row| row.with_fields(&[("host", "10.0.0.7".into())])).collect()
            }
            _ if sql == replica_writers::logins_query(self.host.flavor()) => self.host.logins("import").collect(),
            replica_writers::WHO_MAY_WRITE_SQL => {
                let may_write = |name: &str| named("variable_name", name).with_fields(&[("value", "OFF".into())]);
                let mysql_only = (self.host.flavor() == Flavor::Mysql).then_some("super_read_only");
                std::iter::once("read_only").chain(mysql_only).map(may_write).collect()
            }
            _ if sql == crate::request_work::statement_query(self.host.flavor()) => vec![request::statement(&[])],
            _ if sql.contains("events_stages_current") => vec![request::stage(&[])],
            lock_capture::LATEST_INNODB_STATUS_SQL if self.host.left_out => {
                let product = if self.host.flavor() == Flavor::Mysql { "MySQL" } else { "MariaDB" };
                actor::status(product, &[actor::waits_in_the_text(1, 2), actor::has_rows_in_the_text(2)])
            }
            _ if edges(SelectedLockFamily::Metadata { waiters: 1 })
                && (self.host.left_out || self.host.prepared_owner) =>
            {
                vec![]
            }
            _ if edges(SelectedLockFamily::Data) && self.host.left_out => vec![without_the_list(only_numbers())],
            _ if edges(SelectedLockFamily::Metadata { waiters: 1 }) && self.host.in_get_lock => {
                let asks_for_the_request = parameters == [Value::UInt(101)];
                asks_for_the_request.then(|| in_get_lock(edge())).into_iter().collect()
            }
            _ if edges(SelectedLockFamily::Metadata { waiters: 1 }) => vec![edge()],
            _ if edges(SelectedLockFamily::Data) && without_list => {
                vec![in_get_lock(row_edge(2u64, 102u64))]
            }
            _ if edges(SelectedLockFamily::Data) => {
                Vec::from_iter(self.host.prepared_owner.then(|| row_edge(0u64, Value::Null)))
            }
            _ if sql == native::locks::prepared::list_sql(self.host.flavor()) => vec![],
            _ if sql.contains("IS_USED_LOCK") => vec![],
            _ if sql == lock_capture::table_queues::sql(self.host.flavor(), self.host.version) => {
                [(2u64, "SHARED_WRITE", "GRANTED"), (1, "EXCLUSIVE", "PENDING")].map(contested).into()
            }
            _ if sql.contains("OWNER_EVENT_ID") => {
                // This statement is the last one sent, so the first look finds itself alone.
                let look = self.sent.iter().filter(|sent| *sent == sql).count() - 1;
                let is_unread = self.host.unread_lock.get(look) == Some(&true);
                let unread = is_unread.then(|| ticket(4, 4, "", "GRANTED"));
                endpoint(AT).into_iter().chain(unread).collect()
            }
            _ if sql == crate::activity::selected_request_query(self.host.flavor(), payload::COLUMNS, 2) => {
                let waits_for_a_row = without_list || self.host.left_out || self.host.prepared_owner;
                vec![if waits_for_a_row { updating() } else { waiter() }]
            }
            thread_pool::GROUPS_QUERY => vec![Rec::from_values(vec![
                ("group_id", 1u64.into()),
                ("active_threads", 1u64.into()),
                ("standby_threads", 0u64.into()),
                ("queue_length", 5u64.into()),
                ("is_stalled", 1u64.into()),
            ])],
            _ if sql == thread_pool::sessions::query(true) && self.host.hides_held => {
                return Err(Error::new(ErrorCode::PermissionDenied, "SELECT command denied"));
            }
            _ if [true, false].map(thread_pool::sessions::query).iter().any(|query| query == sql) => vec![],
            _ if clients(true) && self.host.hides_held => {
                return Err(Error::new(ErrorCode::PermissionDenied, "SELECT command denied"));
            }
            _ if clients(true) || clients(false) => vec![],
            _ if sql == unshown::running_statements_sql() => {
                vec![named("id", 75u64).with_fields(&[("info", "INSERT INTO pictures VALUES (7, 'GIF".into())])]
            }
            client_waits::STATES_SQL => {
                vec![named("id", 1u64).with_fields(&[("state", "Sending to client".into())])]
            }
            _ if shape(sql) == shape(&client_waits::running_query(true)) && self.host.hides_held => {
                return Err(Error::new(ErrorCode::PermissionDenied, "SELECT command denied"));
            }
            _ if [true, false].map(|asked| shape(&client_waits::running_query(asked))).contains(&shape(sql)) => vec![],
            _ if sql.contains("PROCESSLIST_ID IN (") => sessions()
                .into_iter()
                .filter(|row| row.unsigned("id").is_ok_and(|id| parameters.contains(&Value::UInt(id.unwrap()))))
                .map(|row| if self.host.left_out { without_the_list(row) } else { row })
                .collect(),
            _ if sql.contains("e.THREAD_ID IN (") && self.host.in_get_lock => {
                vec![actor::text(2, 3, "SELECT GET_LOCK('order 4711', 30)")]
            }
            _ if sql.contains("e.THREAD_ID IN (") => vec![actor::text(2, 3, "UPDATE shop.items SET price = 2")],
            _ if lock_capture::queues::test_support::is_the_question(sql, parameters.len()) => {
                vec![behind_the_second()]
            }
            _ if sql == gaps::waiting_threads_query(1) => {
                vec![named("thread_id", 101u64).with_fields(&[("waits", 1u64.into())])]
            }
            _ if sql.contains("t.PROCESSLIST_COMMAND NOT IN ('Daemon'")
                && (self.host.row_wait || self.host.left_out) =>
            {
                let queue = if self.host.row_wait { (1u64, 1u64.into()) } else { (1_500, Value::Null) };
                let row = waiter().with_fields(&[
                    ("state", "updating".into()),
                    ("elapsed_ps", 40_000_000_000_000u64.into()),
                    ("sessions", 1u64.into()),
                    ("lock_waiting_sessions", 0u64.into()),
                    ("row_waits_now", queue.0.into()),
                    ("row_waits_listed", queue.1),
                ]);
                let row = if self.host.row_wait { actor::in_transaction(row, 421, 45_000, Some(40_000)) } else { row };
                // The other list doesn't know since when.
                let unknown = [("row_wait_ms", Value::Null)];
                vec![row.with_fields(if self.host.refuses_lists { &unknown } else { &[] })]
            }
            _ if sql.contains("t.PROCESSLIST_COMMAND NOT IN ('Daemon'") && self.host.waits_for_client => {
                vec![actor::row_with(1, "Query", true, &[("elapsed_ps", 60_000_000_000_000u64.into())])]
            }
            _ if sql.contains("AS lock_waiting_sessions") && self.host.short_list => {
                vec![waiter().with_fields(&[
                    ("state", "updating".into()),
                    ("elapsed_ps", 40_000_000_000_000u64.into()),
                    ("sessions", 1u64.into()),
                    ("lock_waiting_sessions", 0u64.into()),
                    ("row_waits_now", 1_500u64.into()),
                    ("row_waits_listed", 1_017u64.into()),
                ])]
            }
            _ if sql.contains("AS lock_waiting_sessions") => {
                vec![waiter().with_fields(&[("sessions", 1u64.into()), ("lock_waiting_sessions", 1u64.into())])]
            }
            _ => recorded(sql, &self.now()).unwrap_or_else(|| self.usual(sql)),
        })
    }

    /// What it answers if neither this test nor a read of the table says something else.
    fn usual(&self, sql: &str) -> Vec<Rec> {
        match sql {
            _ if sql.contains("FROM performance_schema.threads") => vec![waiter()],
            _ if sql.contains("FROM performance_schema.events_statements_histogram_by_digest")
                || sql.contains("performance_schema.replication_group_member")
                || sql.contains("performance_schema.error_log")
                || sql == session_memory::EVENT_QUERY =>
            {
                vec![]
            }
            _ => vec![self.point()],
        }
    }

    /// The table can hold up to 1,048,576 digests. That's more than any read lists.
    fn digests(&self) -> Vec<Rec> {
        let columns = workload::known_digest_columns().into_iter();
        let amounts = columns.filter(|name| name.starts_with("SUM_") || name == "COUNT_STAR");
        let mut row: Vec<_> = amounts.map(|name| (name, "7".into())).collect();
        row.extend((0..crate::digest_history::KINDS).map(|kind| (format!("w{kind}"), 7u64.into())));
        row.extend([
            ("statements".into(), if self.host.large { 1_048_576u32 } else { 1 }.into()),
            ("calls".into(), 0u64.into()),
            ("counted_since_us".into(), FIRST_SEEN_US.into()),
            ("first_seen_us".into(), FIRST_SEEN_US.into()),
            ("took_us".into(), 200_000u64.into()),
            ("schema_name".into(), "shop".into()),
            ("digest".into(), "0123456789abcdef0123456789abcdef".into()),
            ("observed_at".into(), self.now().into()),
            ("sql_text".into(), "SELECT `name` FROM `orders` WHERE `id` = ?".into()),
            ("source_text_bytes".into(), 42u64.into()),
        ]);
        vec![Rec::from_values(
            row.iter().map(|(name, value): &(String, Value)| (name.as_str(), value.clone())).collect(),
        )]
    }

    /// The names of the tables. Each time that somebody asks there is another one.
    fn tables(&self) -> Vec<Rec> {
        let asked = self.sent.iter().filter(|sql| sql.contains(crate::catalog::TABLE_NAMES)).count();
        let tables = if self.host.large { 501 + asked } else { 1 };
        (0..tables).map(|table| named("name", format!("table_{table:04}"))).collect()
    }

    /// A later read of the same server.
    fn now(&self) -> String {
        AT.replace(".1", &format!(".{}", 1 + self.reads))
    }

    /// One row with every column that a read of a single row can ask for.
    fn point(&self) -> Rec {
        Rec::from_values(vec![
            ("database_name", "shop".into()),
            ("names_case", self.host.names_case.into()),
            ("folded_name", "shop".into()),
            ("raised_name", "SHOP".into()),
            ("server_id", 1u64.into()),
            ("server_name", "fixture".into()),
            ("connection_id", 90u64.into()),
            ("version", self.host.version.into()),
            ("login", "reader@%".into()),
            ("performance_schema", u64::from(self.host.instrumented).into()),
            ("read_only", u64::from(self.host.read_only).into()),
            ("innodb_read_only", 0u64.into()),
            ("observed_at", self.now().into()),
            ("observed_second", 1_577_858_400u64.into()),
            ("uptime", 100u64.into()),
            ("native_member", self.host.member().into()),
            ("server_uuid", self.host.member().into()),
            ("server_uid", self.host.member().into()),
            ("wsrep_on", "ON".into()),
            ("node_name", "db-1".into()),
            ("plugin_status", "ACTIVE".into()),
            ("group_id", group::GROUP.into()),
            ("log_error_services", "log_sink_internal".into()),
            ("handling", "pool-of-threads".into()),
            ("groups_configured", "1".into()),
            ("groups_visible", 1u64.into()),
            ("event_scheduler", "OFF".into()),
            ("session_time_zone", "+00:00".into()),
            ("at", "2026-03-04T12:00:00Z".into()),
            ("status", STATUS.into()),
            ("enabled", "YES".into()),
            ("variable_name", "Uptime".into()),
            ("value", "100".into()),
            ("calls", 0u64.into()),
            ("schema_name", "shop".into()),
            ("digest", "0123456789abcdef0123456789abcdef".into()),
            ("quantile_95", 10u64.into()),
            ("quantile_99", 20u64.into()),
        ])
    }
}

/// A lock on the table for which the request of the poll waits.
fn contested((session, mode, status): (u64, &str, &str)) -> Rec {
    Rec::from_values(vec![
        ("listed", "YES".into()),
        ("session", session.into()),
        ("thread", (100 + session).into()),
        ("resource", "TABLE".into()),
        ("object", "shop.items".into()),
        ("mode", mode.into()),
        ("status", status.into()),
    ])
}

fn behind_the_second() -> Rec {
    Rec::from_values(vec![
        ("waiter", 421u64.into()),
        ("blocking", 2u64.into()),
        ("blocking_transaction_id", 420u64.into()),
        ("blocking_transaction_state", "RUNNING".into()),
        ("blocking_native_thread", 102u64.into()),
        ("waits_too", 0u64.into()),
        ("place", "5:3:2".into()),
        ("resource", "RECORD".into()),
        ("object", "shop.items".into()),
        ("index_name", "PRIMARY".into()),
    ])
}

fn named(field: &str, name: impl Into<Value>) -> Rec {
    Rec::from_values(vec![(field, name.into())])
}

fn enabled(name: &str) -> Rec {
    named("name", name).with_fields(&[("enabled", "YES".into())])
}

fn sessions() -> [Rec; 3] {
    [waiter(), actor::row(2, "Sleep", false), actor::row(3, "Query", true)]
}

/// The request was seen while the server still had its instruments, whatever the read meets now.
async fn blocked_request(host: &Host, metadata: bool) -> Result<BlockingRequest> {
    let host = Host { version: host.version, instrumented: true, ..Default::default() };
    let mut session = Session::new(host);
    let frame =
        activity::capture(&mut session, &host, &CollectionBudget::default(), &mut EarlierPolls::default()).await?;
    let [waiting] = frame.rows.as_slice() else { return Err(crate::invalid()) };
    let origin = RequestOrigin {
        target: &frame.context.target,
        partition: &frame.context.partition,
        database_writable: frame.context.database_writable,
        observed_at: &frame.snapshot.at,
        actor: &waiting.key,
        statement_identity: waiting.statement_identity.as_ref(),
        code: None,
    };
    let execution = metadata.then(|| LocalResourceReadScope::from_context(&frame.context)).transpose()?;
    BlockingRequest::from_origin(ACTIVITY, origin, execution)
}

/// What the collector lets a read send that it starts by itself, after the driver has set up the session.
fn allowed(read: &ReadDeclaration) -> u32 {
    read.bounded(&CollectionBudget::default()).max_queries - SESSION_SETUP_QUERIES
}

async fn run(read: &ReadDeclaration, session: &mut Session, host: &Host) -> Result<()> {
    let mut budget = read.budget();
    if host.few_queries {
        budget.max_queries = 10;
    }
    match read.kind {
        ReadKind::Activity => {
            let mut earlier = EarlierPolls::default();
            activity::capture(session, host, &budget, &mut earlier).await.map(drop)
        }
        ReadKind::Blocking | ReadKind::MetadataLocks => {
            let request = blocked_request(host, matches!(read.kind, ReadKind::MetadataLocks)).await?;
            Box::pin(blocking::capture(session, host, &request, &budget)).await.map(drop)
        }
        ReadKind::DeadlockHistory => {
            let window = DeadlockHistory { from: "2026-03-04T11:00:00Z".into(), until: "2026-03-04T13:00:00Z".into() };
            database(window, session, host, &budget).await
        }
        ReadKind::RuntimeDistributions => database(RuntimeDistributions, session, host, &budget).await,
        ReadKind::Jobs => database(ScheduledEvents, session, host, &budget).await,
        ReadKind::GroupMemberLog => {
            let asked = MemberLogRequest {
                address: "db-2.example:3306".into(),
                from: "2020-01-01T00:00:00Z".into(),
                until: "2020-01-01T00:05:00Z".into(),
            };
            let server = identity::resource(host.flavor(), host.member())?;
            database(MemberLog { server, asked }, session, host, &budget).await
        }
        ReadKind::ReplicaWriters => database(ReplicaWritersRead, session, host, &budget).await,
        ReadKind::ConflictLosers => database(losers_of(host)?, session, host, &budget).await,
        ReadKind::CurrentRequestWork => progress::current_request(session, host, 7, None, &budget).await.map(drop),
        ReadKind::Instance(read) => read.visit(Runs { session, host, budget: &budget }).await,
        ReadKind::Snapshot(kind) => {
            let mut earlier = None;
            for reads in 0..if matches!(kind, StatementCounters) { 2 } else { 1 } {
                session.reads = reads;
                session.allowance.renew(allowed(read));
                let mut paged = PagedRead::new(kind, &budget).after(earlier);
                let is_refused = |sql: &str| host.hides_held && FROM_INSTRUMENTS.iter().any(|name| sql.contains(name));
                verified(Ok(pages(&mut paged, session, host, is_refused).await?.unchanged))?;
                earlier = paged.remembered();
            }
            Ok(())
        }
    }
}

/// The driver's part of a read in pages. The server refuses some of its statements.
async fn pages(
    paged: &mut PagedRead,
    session: &mut Session,
    host: &Host,
    is_refused: impl Fn(&str) -> bool,
) -> Result<SnapshotRecheck<MysqlSettingsFrame>> {
    let took = Took { statement: Duration::from_millis(1), read: Duration::from_millis(10) };
    paged.describe(session, host).await?;
    paged.begin()?;
    loop {
        let statement = paged.next_statement()?.ok_or_else(crate::invalid)?;
        session.send(&statement.sql, &statement.parameters)?;
        let sql = &statement.sql;
        // The other form also names the server's own list, and only for a server without the Performance Schema.
        let is_own_list = host.refuses_lists
            && server_lists::instead_of(sql).is_some()
            && !sql.contains("WHERE NOT @@GLOBAL.performance_schema");
        let rows = match sql {
            _ if is_refused(sql) || is_own_list => vec![],
            _ if sql.contains(" AS took_us") => session.digests(),
            _ if sql.contains(crate::catalog::TABLE_NAMES) => session.tables(),
            _ if sql.contains(" AS surely") && host.left_out => {
                vec![named("id", Value::Null).with_fields(&[("row_waits_now", 1_500u64.into())])]
            }
            _ if sql == lock_capture::LATEST_INNODB_STATUS_SQL => actor::status("MariaDB", &[]),
            _ => vec![],
        };
        paged.decode(rows, true, host.owner().grammar())?;
        let denied = || Err(Error::new(ErrorCode::PermissionDenied, "SELECT command denied"));
        let ended = match sql {
            _ if is_own_list => Err(server_lists::refusal()),
            _ if is_refused(sql) => denied(),
            _ => Ok(()),
        };
        if paged.finish_stream(ended, took)? {
            return paged.recheck(session, host).await;
        }
    }
}

/// Nobody could compare the next read with this one if it were lost.
#[test]
fn a_read_of_the_counters_is_whole_without_the_sql_of_its_statements_and_says_why_it_has_none() {
    let host = Host { version: VERSIONS[0], instrumented: true, ..Default::default() };
    for is_refused in [false, true] {
        let mut session = Session::within(host, 128);
        let mut paged = PagedRead::new(StatementCounters, &CollectionBudget::ordinary_read());
        let texts = |sql: &str| is_refused && sql.contains(" AND DIGEST IN (");
        let read = complete(pages(&mut paged, &mut session, &host, texts)).unwrap();
        let [SnapshotScope::Available { failure: None, part: None, unread_texts, .. }] = read.scopes.as_slice() else {
            panic!("the counters are there")
        };
        assert_eq!(unread_texts.is_some(), is_refused, "{unread_texts:?}");
        assert!(read.unchanged && paged.remembered().is_some());
        let asked = session.sent.iter().filter(|sql| sql.contains("DIGEST_TEXT")).collect::<Vec<_>>();
        let [asked] = asked.as_slice() else { panic!("the texts are asked for once: {asked:?}") };
        assert!(asked.contains("DIGEST IN (?) LIMIT 1"), "only for the statements that did something: {asked}");
    }
}

fn losers_of(host: &Host) -> Result<ConflictLosersRead> {
    let asked = ConflictRequest {
        trace: ConflictTrace::of(host.flavor()),
        from: "2019-12-31T23:50:00Z".into(),
        until: "2019-12-31T23:55:00Z".into(),
    };
    Ok(ConflictLosersRead { server: identity::resource(host.flavor(), host.member())?, asked })
}

async fn database<Q: DatabaseQuery>(
    query: Q,
    session: &mut Session,
    host: &Host,
    budget: &CollectionBudget,
) -> Result<()> {
    let (_, before) = query.observe(session, host, budget).await?;
    verified(query.verify(session, host, &before).await)
}

struct Runs<'a> {
    session: &'a mut Session,
    host: &'a Host,
    budget: &'a CollectionBudget,
}

impl<'a> InstanceVisitor for Runs<'a> {
    type Output = Pin<Box<dyn Future<Output = Result<()>> + 'a>>;

    fn read<Q: InstanceQuery>(self) -> Self::Output {
        let Self { session, host, budget } = self;
        Box::pin(async move {
            let member = identity::resource(host.flavor(), host.member())?;
            let (_, before) = Q::observe(session, &member, Q::row_limit(budget)).await?;
            verified(Q::verify(session, &before).await)
        })
    }
}

fn verified(unchanged: Result<bool>) -> Result<()> {
    unchanged?.then_some(()).ok_or_else(|| CollectionStop::SourceChanged.error())
}

/// The number of bound values, of questions about a lock and the row limit follow the budget and the rows that came before,
/// and so do the amounts of work that a digest has to pass. A poll writes the name of its database into the text.
fn shape(sql: &str) -> String {
    let mut text = sql.replace("CAST('shop' AS BINARY)", "CAST(? AS BINARY)");
    // The limit of an answer about one session also stands in the lists inside.
    for before in [">", " LIMIT "] {
        let mut parts = text.split(before);
        let first = parts.next().unwrap_or_default().to_owned();
        text = parts.fold(first, |text, part| {
            let after = part.trim_start_matches(|digit: char| digit.is_ascii_digit());
            let number = if after.len() < part.len() { "n" } else { "" };
            format!("{text}{before}{number}{after}")
        });
    }
    while text.contains("?,?") {
        text = text.replace("?,?", "?");
    }
    text.replace(&format!(" UNION ALL {}", crate::application_locks::QUESTION), "")
}

#[test]
fn every_read_sends_exactly_the_statements_of_its_row() {
    for read in DECLARED {
        let mut finished = false;
        for version in VERSIONS {
            let (mut declared, mut sent, mut complete_here) = (BTreeSet::new(), BTreeSet::new(), false);
            for host in Host::cases(version).into_iter().filter(|host| read.is_guarded() || !host.profiled) {
                let mut session = Session::within(host, allowed(read));
                take_never_selected();
                let result = complete(run(read, &mut session, &host));
                let missing = take_never_selected();
                assert!(
                    missing.is_empty(),
                    "{} reads {missing:?} of {version}, and its statements select none",
                    read.id
                );
                assert!(!session.allowance.refused(), "{} needs more queries than it may send to {version}", read.id);
                let statements = (read.statements)(host.server()).unwrap();
                let row = statements.iter().map(|sql| shape(sql)).collect::<BTreeSet<_>>();
                let others =
                    statements.iter().filter(|_| host.refuses_lists).filter_map(|sql| server_lists::instead_of(sql));
                let others = others.map(|sql| shape(&sql)).collect::<BTreeSet<_>>();
                let covered = check_release(read.approved, Flavor::of_version(version), version).is_ok();
                let signed = if host.profiled && covered { read.guarded_templates().unwrap() } else { vec![] };
                let signed = signed.iter().map(|sql| shape(sql)).collect::<BTreeSet<_>>();
                for sql in session.sent.iter().map(|sql| shape(sql)) {
                    assert!(
                        row.contains(&sql) || others.contains(&sql),
                        "{} sent an undeclared statement to {version}: {sql}",
                        read.id
                    );
                    assert!(
                        signed.is_empty() || signed.contains(&sql),
                        "{} sent {version} a statement that its policy doesn't sign: {sql}",
                        read.id
                    );
                    sent.insert(sql);
                }
                declared.extend(row);
                complete_here |= result.is_ok();
            }
            if complete_here {
                let unsent = declared.difference(&sent).collect::<Vec<_>>();
                assert!(unsent.is_empty(), "{} never sends {unsent:?} to {version}", read.id);
            }
            let approved = check_release(read.approved, Flavor::of_version(version), version).is_ok();
            assert!(complete_here || !approved, "{} is approved for {version} and doesn't finish there", read.id);
            finished |= complete_here;
        }
        assert!(finished, "{} completed on no server, so its row is not proven", read.id);
    }
}

/// MariaDB counts nothing for its logins until somebody switches it on. The report has to say so, and not that nobody did it.
#[test]
fn a_server_that_counts_nothing_for_its_logins_says_what_to_switch_on() {
    for (id, what) in [
        ("mysql.replica-writers", "which logins have changed rows on this server"),
        ("mysql.conflict-losers", "whose changes were given up"),
    ] {
        let read = DECLARED.iter().find(|read| read.id == id).unwrap();
        for version in ["8.4.6", "11.8.9-MariaDB-ubu2404"] {
            let host = Host { version, instrumented: false, ..Default::default() };
            let mut session = Session::within(host, allowed(read));
            let said = complete(run(read, &mut session, &host)).unwrap_err().to_string();
            assert!(said.contains(what) && said.contains("performance_schema=ON"), "{said}");
            let counted = [replica_writers::logins_query(host.flavor()), ConflictTrace::of(host.flavor()).query()];
            assert!(!session.sent.iter().any(|sql| counted.contains(&sql.as_str())), "{id} on {version}");
        }
    }
}

/// The report names eight, so it has to know that there are more.
#[test]
fn a_question_about_logins_says_whether_it_has_them_all() {
    for version in ["8.4.6", "11.8.9-MariaDB"] {
        for (large, expected) in [(false, (1, true)), (true, (8, false))] {
            let host = Host { version, instrumented: true, large, ..Default::default() };
            let found = |id| {
                let read = DECLARED.iter().find(|read| read.id == id).unwrap();
                let (mut session, budget) = (Session::within(host, allowed(read)), read.budget());
                let answer = match read.kind {
                    ReadKind::ReplicaWriters => {
                        complete(ReplicaWritersRead.observe(&mut session, &host, &budget)).unwrap().0
                    }
                    _ => complete(losers_of(&host).unwrap().observe(&mut session, &host, &budget)).unwrap().0,
                };
                match answer {
                    FrozenCapture::ReplicaWriters { found, coverage, .. } => {
                        (found.logins.len(), coverage.fully_observed())
                    }
                    FrozenCapture::ConflictLosers { found, coverage, .. } => {
                        (found.losers.len(), coverage.fully_observed())
                    }
                    _ => unreachable!("{id} asks for something else"),
                }
            };
            assert_eq!(["mysql.replica-writers", "mysql.conflict-losers"].map(found), [expected; 2], "{version}");
        }
    }
}

/// Another member gave up other changes, and the other product keeps something else about them.
#[test]
fn only_the_member_that_gave_up_the_changes_is_asked_whose_they_were() {
    let read = DECLARED.iter().find(|read| read.id == "mysql.conflict-losers").unwrap();
    for (version, other_trace) in
        [("8.4.6", ConflictTrace::FailedCommits), ("11.8.9-MariaDB", ConflictTrace::RefusedByTheGroup)]
    {
        let host = Host { version, instrumented: true, ..Default::default() };
        let mut session = Session::within(host, allowed(read));
        complete(run(read, &mut session, &host)).unwrap();
        assert_eq!(session.queries_left(), 0, "the limit is what the read needs");
        let asked = |change: fn(&mut ConflictLosersRead, ConflictTrace)| {
            let mut query = losers_of(&host).unwrap();
            change(&mut query, other_trace);
            let mut session = Session::within(host, allowed(read));
            complete(query.observe(&mut session, &host, &read.budget())).map(drop).unwrap_err().detail
        };
        let changed = Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::SourceChanged));
        assert_eq!(asked(|query, _| query.server.native = NativeIdentity::new("another member")), changed);
        assert_eq!(asked(|query, other| query.asked.trace = other), changed);
    }
}

/// Only a server that keeps `Stock` in its catalog and counts for `stock` is asked for the names, once right before such a
/// list. All others get what they would get without this, one statement after the other.
#[test]
fn no_server_is_asked_for_the_names_of_tables_that_its_counters_have_as_well() {
    const HAS_NAMES: &str = "the names of the tables";
    let is_folded = |sql: &str| {
        ["table_io_waits_summary_by_table WHERE", "information_schema.COLUMN_STATISTICS", "mysql.column_stats"]
            .iter()
            .any(|list| sql.contains(list))
    };
    let mut lists = BTreeSet::new();
    for read in DECLARED {
        for version in VERSIONS {
            let sent = |names_case| {
                let host = Host { version, instrumented: true, large: true, names_case, ..Default::default() };
                let mut session = Session::within(host, allowed(read));
                let result = complete(run(read, &mut session, &host)).map_err(|error| error.code);
                let short = |sql: String| {
                    if sql.contains(crate::catalog::TABLE_NAMES) { HAS_NAMES.to_owned() } else { sql }
                };
                (session.sent.into_iter().map(short).collect::<Vec<_>>(), result)
            };
            let (exact, folded) = (sent(0), sent(2));
            assert_eq!(exact, sent(1), "{} on {version}", read.id);
            // MariaDB has no whole number for a statement there, so such a read says that instead.
            if folded.1 != exact.1 {
                assert_eq!((Flavor::of_version(version), &folded.1), (Flavor::Mariadb, &Err(ErrorCode::Unsupported)));
                continue;
            }
            let mut expected = Vec::new();
            for sql in &exact.0 {
                if is_folded(sql) {
                    lists.insert(read.id);
                    expected.push(HAS_NAMES);
                }
                expected.push(sql);
            }
            assert_eq!(folded.0, expected, "{} on {version}", read.id);
        }
    }
    assert_eq!(Vec::from_iter(lists), ["mysql.operational", "mysql.statistics"]);
}

/// The answer to a question about a lock that may send only so many queries, and how many it counted.
fn answer_within(limit: u32, host: Host, request: &BlockingRequest) -> Result<(BlockingCapture, u32)> {
    let mut session = Session::within(host, limit);
    let budget = blocking::bounded_budget(&CollectionBudget::default());
    let answer = complete(Box::pin(blocking::capture(&mut session, &host, request, &budget)))?;
    Ok((answer, limit - session.allowance.left()))
}

/// 1,001 sessions wait for a row, so the server is told to do without its lists. The text says who has the row, and the
/// answer still has what that session ran. A value from the text stands nowhere.
#[test]
fn a_question_about_a_long_queue_names_who_has_the_row_and_what_it_ran() {
    for version in VERSIONS {
        let usual = Host { version, instrumented: true, ..Default::default() };
        if !usual.is_dear() {
            continue;
        }
        let request = complete(blocked_request(&usual, false)).unwrap();
        let (answer, needed) = answer_within(LOCK_QUERIES, Host { left_out: true, ..usual }, &request).unwrap();
        assert!(needed <= LOCK_QUERIES, "{version}: {needed}");
        let [waiter, holder] = answer.frame.rows.as_slice() else { panic!("both on {version}") };
        let wait = waiter.wait.as_ref().unwrap();
        let session = ActivityWaitOwner::Session { id: "2".into(), generation: Some("102".into()) };
        assert_eq!((wait.owners.as_slice(), wait.elapsed_ms), ([session].as_slice(), Some(Counter::new(7_000))));
        let status = if usual.flavor() == Flavor::Mysql {
            ActivityBlockingStatus::OnlyCandidate
        } else {
            ActivityBlockingStatus::Known
        };
        assert_eq!(waiter.blocking_status, status, "{version}");
        assert_eq!((holder.key.session.id.as_str(), holder.open_transactions), ("2", Some(1)));
        assert_eq!(holder.transaction_age_ms, Some(Counter::new(90_000)));
        let Some(PreviousRequest::Statement { text: DefinitionPayload::Available { text, .. } }) = &holder.previous
        else {
            panic!("what it ran last")
        };
        assert!(text.contains("UPDATE shop.items"), "{text}");
        assert!(answer.missing.iter().all(|one| one.part != AnswerPart::Locks), "{:?}", answer.missing);
        // Who has the row is known, but not since when the others wait. That says how many they are and why nobody asked.
        let queue = MissingReason::LongQueue { waiting: 1_001 };
        assert!(answer.missing.contains(&MissingPart { part: AnswerPart::Transactions, reason: queue }), "{version}");
        assert!(!format!("{:?} {:?}", answer.frame.rows, answer.missing).contains(actor::MARKED));
    }
}

/// A person can allow a question fewer queries than it declares, and a new read can be missing in the declared number.
#[test]
fn a_question_that_reaches_its_limit_keeps_who_is_in_the_way_and_says_what_it_did_not_ask() {
    for version in VERSIONS {
        let usual = Host { version, instrumented: true, ..Default::default() };
        let request = complete(blocked_request(&usual, false)).unwrap();
        for host in [usual, Host { in_get_lock: true, ..usual }, Host { in_get_lock: true, late_list: true, ..usual }] {
            let ask = |limit| answer_within(limit, host, &request);
            let in_front = |answer: &BlockingCapture| answer.frame.rows[0].wait.as_ref().unwrap().owners.clone();
            let (whole, needed) = ask(LOCK_QUERIES).unwrap();
            assert!(!in_front(&whole).is_empty() && needed <= LOCK_QUERIES, "{version}: {needed}");
            assert!(whole.missing.iter().all(|one| one.reason != MissingReason::LimitReached), "{version}");
            // The locks and the sessions, each twice and between two bounds. Less than that proves nothing.
            let without = (1..needed).rev().find(|limit| ask(*limit).is_err()).unwrap();
            assert!(needed - without > 2, "{version}: only {without} of {needed} are too few");
            for limit in without + 1..needed {
                let (answer, sent) = ask(limit).unwrap();
                assert!(sent <= limit, "{version}: {sent} of {limit}");
                assert_eq!(in_front(&answer), in_front(&whole), "{version}: {limit} of {needed}");
                let unasked = answer.missing.iter().any(|one| one.reason == MissingReason::LimitReached);
                assert!(unasked, "{version}: {limit} of {needed}: {:?}", answer.missing);
            }
            for limit in 1..=without {
                let error = ask(limit).err().unwrap();
                assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit, "{version}: {limit}");
            }
        }
    }
}

/// The entry that nobody can read may be the one in the way. So the answer names the others and says that it isn't sure.
#[test]
fn a_table_lock_that_cannot_be_read_is_said_whichever_look_had_it() {
    let unclear = MissingPart { part: AnswerPart::Locks, reason: MissingReason::UnclearLock };
    for unread_lock in [[false, false], [true, false], [false, true], [true, true]] {
        let host = Host { version: "8.4.6", instrumented: true, unread_lock, ..Default::default() };
        let request = complete(blocked_request(&host, true)).unwrap();
        let (answer, _) = answer_within(u32::MAX, host, &request).unwrap();
        let has_unread = unread_lock != [false, false];
        assert_eq!(answer.missing.contains(&unclear), has_unread, "{unread_lock:?}: {:?}", answer.missing);
        let waits = answer.frame.rows.iter().filter_map(|row| row.wait.as_ref()?.resources.as_ref()).flatten();
        let points: Vec<_> = waits.filter_map(|lock| lock.native.as_deref()).collect();
        let [point] = points.as_slice() else { panic!("one list of the locks: {points:?}") };
        assert_eq!((point.snapshot_complete, point.tickets.len()), (!has_unread, 3), "{unread_lock:?}");
    }
}

/// Nobody asked the server, so the answer doesn't say that the server didn't tell.
#[test]
fn a_question_without_room_for_the_name_of_a_prepared_transaction_says_that_it_did_not_ask() {
    let unasked = MissingPart { part: AnswerPart::TransactionName, reason: MissingReason::LimitReached };
    for version in VERSIONS {
        let host = Host { version, instrumented: true, prepared_owner: true, ..Default::default() };
        let request = complete(blocked_request(&host, false)).unwrap();
        let (whole, needed) = answer_within(LOCK_QUERIES, host, &request).unwrap();
        let (answer, _) = answer_within(needed - 1, host, &request).unwrap();
        assert_eq!((whole.missing, answer.missing), (vec![], vec![unasked.clone()]), "{version}: {needed}");
        let [waiting] = answer.frame.rows.as_slice() else { panic!("{version}: no session works in it") };
        let [ActivityWaitOwner::Transaction { owner, .. }] = waiting.wait.as_ref().unwrap().owners.as_slice() else {
            panic!("{version}: one transaction")
        };
        assert_eq!((*owner, waiting.session_context.unseen_owners.len()), (TransactionWaitOwner::Prepared, 0));
    }
}

/// By that number, a poll that stops at its limit knows whether it still has everybody who waits for a lock.
#[test]
fn a_poll_of_every_session_hands_on_how_many_wait_even_if_the_release_cannot_count_them() {
    let mut counted = BTreeSet::new();
    for version in VERSIONS {
        let host = Host { version, instrumented: true, ..Default::default() };
        let mut session = Session::new(host);
        let poll = complete(activity::capture(
            &mut session,
            &host,
            &CollectionBudget::default(),
            &mut EarlierPolls::default(),
        ))
        .unwrap();
        let asks = session.sent.iter().any(|sql| sql.contains("AS lock_waiting_sessions"));
        assert_eq!(poll.snapshot.counted.waiting_for_lock, Some(1), "{version}");
        let started = culprit_model::UtcInstant::parse("2020-01-01T05:58:20Z").unwrap();
        assert_eq!(poll.snapshot.coverage.server_started_at, Some(started), "100 seconds before: {version}");
        counted.insert(asks);
    }
    assert_eq!(counted, BTreeSet::from([false, true]), "the server counts them, or the poll does");
}

#[test]
fn each_row_belongs_to_the_kind_that_names_it() {
    let ids = DECLARED.iter().map(|read| read.id).collect::<BTreeSet<_>>();
    assert_eq!(ids.len(), DECLARED.len());
    for read in DECLARED {
        assert_eq!(read.kind.declared().id, read.id);
        assert_eq!(read.guarded_templates().is_ok(), read.is_guarded(), "{}", read.id);
    }
}

#[test]
fn guarded_lock_templates_budget_the_root_separately_and_use_the_correct_projection() {
    for read in DECLARED.iter().filter(|read| matches!(read.kind, ReadKind::Blocking | ReadKind::MetadataLocks)) {
        let templates = read.guarded_templates().unwrap();
        let cap = read.budget().max_snapshot_rows as usize;
        let expected =
            lock_capture::selected_lock_query(Flavor::Mysql, "8.4.0", SelectedLockFamily::Data, cap).unwrap();
        assert!(templates.contains(&expected));
        assert!(
            templates
                .contains(&crate::activity::selected_participants_query(cap, cap + 1, InnodbLists::Cheap).unwrap())
        );
        assert!(templates.contains(&payload::texts_query(cap).unwrap()));
    }
}

/// They list only the objects that the login may use.
const OBJECTS: &[&str] = &[
    "information_schema.check_constraints",
    "information_schema.column_statistics",
    "information_schema.columns",
    "information_schema.key_column_usage",
    "information_schema.partitions",
    "information_schema.statistics",
    "information_schema.table_constraints",
    "information_schema.tables",
];

/// Every login may read them, since MySQL 5.7.9.
const OPEN: &[&str] = &["performance_schema.global_status", "performance_schema.global_variables"];

/// What a statement needs, from the tables that it names.
fn needed(sql: &str, flavor: Flavor) -> Vec<&'static str> {
    let sql = OPEN.iter().fold(sql.to_ascii_lowercase(), |sql, open| sql.replace(open, ""));
    // Which columns the server's own tables have. Those tables decide who sees them, not the objects of the database.
    let layout = ["information_schema", "performance_schema"].map(|own| format!("table_schema='{own}'"));
    let objects = if layout.iter().any(|own| sql.contains(own)) { &[] } else { OBJECTS };
    let replication = match flavor {
        Flavor::Mysql => "REPLICATION CLIENT",
        Flavor::Mariadb => "REPLICA MONITOR",
    };
    let (routines, foreign_keys) = match flavor {
        Flavor::Mysql => (rights::SHOW_ROUTINE, "SELECT"),
        Flavor::Mariadb => (rights::READ_ROUTINES, rights::SHOW_VIEW),
    };
    [
        ("performance_schema.", "SELECT ON performance_schema.*"),
        ("information_schema.innodb_", "PROCESS"),
        ("information_schema.processlist", "PROCESS"),
        ("information_schema.thread_pool", "PROCESS"),
        ("show engine", "PROCESS"),
        (" replica", replication),
        (" slave", replication),
        ("information_schema.events", "EVENT"),
        ("information_schema.triggers", "TRIGGER"),
        ("information_schema.routines", routines),
        ("information_schema.referential_constraints", foreign_keys),
        ("mysql.innodb_table_stats", "SELECT ON mysql.innodb_table_stats"),
        ("mysql.innodb_index_stats", "SELECT ON mysql.innodb_index_stats"),
    ]
    .into_iter()
    .chain(objects.iter().map(|name| (*name, "SELECT")))
    .filter_map(|(name, right)| sql.contains(name).then_some(right))
    .collect()
}

#[test]
fn a_row_names_the_right_that_opens_what_its_statements_read() {
    let mut wrong = vec![];
    for read in DECLARED {
        for version in VERSIONS {
            let server = Server { flavor: Flavor::of_version(version), version };
            let platform = match server.flavor {
                Flavor::Mysql => rights::MYSQL,
                Flavor::Mariadb => rights::MARIADB,
            };
            let own: BTreeSet<_> = read
                .rights
                .iter()
                .filter(|right| right.on.is_empty() || right.on.contains(&platform))
                .flat_map(|right| right.right.split(" + "))
                .collect();
            let mut sent = (read.statements)(server).unwrap();
            // A login that may not see who holds a table, or the names of the applications, gets the rest of the answer from
            // the statement without them.
            sent.retain(|sql| !FROM_INSTRUMENTS.iter().any(|name| sql.contains(name)));
            // Counters whose table the login may not see in the catalog are left out, and their source says so. The lists of
            // the tables themselves have more statements that need this right.
            sent.retain(|sql| !sql.contains(crate::catalog::TABLE_NAMES));
            let mut needed: BTreeSet<_> = sent.iter().flat_map(|sql| needed(sql, server.flavor)).collect();
            // They ask the server whether the login has it. Without it their answer isn't complete.
            if matches!(read.kind, ReadKind::Activity | ReadKind::Blocking | ReadKind::MetadataLocks) {
                needed.insert("PROCESS");
            }
            if own != needed {
                wrong.push((read.id, version, own, needed));
            }
        }
    }
    assert!(wrong.is_empty(), "read, server, rights of its row, rights of its statements: {wrong:#?}");
}

#[test]
fn a_scan_names_the_right_that_the_read_of_the_same_facts_names() {
    for (source, id) in [
        (sources::CURRENT_REQUEST_WORK, "mysql.current-request-work"),
        (sources::FOREIGN_KEYS, "mysql.foreign-keys"),
        (sources::GROUP_REPLICATION, "mysql.group-replication"),
        (sources::NATIVE_FAILURES, "mysql.native-failures"),
        (sources::REPLICATION, "mysql.replication"),
        (sources::SCHEDULED_EVENTS, "mysql.jobs"),
        (sources::SESSION_MEMORY, "mysql.session-memory"),
        (sources::TRIGGERS, "mysql.triggers"),
    ] {
        let read = DECLARED.iter().find(|read| read.id == id).unwrap();
        assert_eq!(source.needs, read.rights, "{id}");
    }
}

#[test]
fn a_scan_names_every_right_that_opens_the_statistics_of_innodb() {
    let sent = [
        crate::catalog::innodb_analyze_times_query(1).unwrap(),
        crate::catalog::innodb_index_pages_query(1).unwrap(),
        crate::catalog::innodb_dictionary_limited_query(Flavor::Mysql, "8.4.0", 1),
    ];
    let needed: BTreeSet<_> = sent.iter().flat_map(|sql| needed(sql, Flavor::Mysql)).collect();
    let [named] = sources::INNODB_STATISTICS.needs else { panic!("one name for every server") };
    assert_eq!(named.right.split(" + ").collect::<BTreeSet<_>>(), needed);
}

/// A schedule asks each minute only what can't send more than this. With one statement more, the sessions would be looked at
/// every five minutes, and a lock that is gone by then would never open an incident.
#[test]
fn a_look_at_the_sessions_may_send_no_more_than_a_schedule_lets_it_each_minute() {
    assert_eq!(ReadKind::Activity.declared().budget().max_queries, 26);
}

/// The numbers are the most that one such question costs a server.
#[test]
fn a_question_about_a_lock_is_no_regular_read_and_has_a_limit_of_its_own() {
    assert!(ReadKind::Activity.declared().is_profiled_baseline());
    for (kind, queries) in [(ReadKind::Blocking, 45), (ReadKind::MetadataLocks, 49)] {
        assert!(kind.declared().is_guarded() && !kind.declared().is_profiled_baseline());
        assert_eq!(kind.declared().budget().max_queries, queries);
    }
}

/// The shared check of all engines only sees that a read has an approval. With one for MySQL alone, the incidents of MariaDB
/// would never open by themselves, and nobody would notice. With one for both, the collector would wait for what one of them
/// doesn't have.
#[test]
fn an_approved_read_goes_to_every_release_that_has_what_it_asks_for_and_misses_nothing_on_the_others() {
    for read in DECLARED.iter().filter(|read| read.is_guarded()) {
        for release in Approved::EVERY.known() {
            // A release that got something in one of its versions has it.
            let (numbers, version) = release.first_version.rsplit_once('.').unwrap();
            let suffix = version.trim_start_matches(|letter: char| letter.is_ascii_digit());
            let version: &'static str = format!("{numbers}.99{suffix}").leak();
            let server = server::Server { version, is_replica: false, troubles: server::Troubles::None };
            let answer = server.answer(crate::instance::PLATFORM_SQL, server::Moment::default()).unwrap();
            let platform = complete(native::instance::platform(&mut Read::with(vec![Ok(answer)]))).unwrap();
            let has = |kind| offered(&platform).contains(&kind);
            let is_there = match read.kind {
                ReadKind::Instance(kind) => has(kind),
                ReadKind::GroupMemberLog => has(InstanceRead::GroupReplication) && has(InstanceRead::NativeFailures),
                _ => true,
            };
            let refused = check_release(read.approved, release.flavor, version).err();
            assert_eq!(refused.is_none(), is_there, "{} on {version}", read.id);
            let is_missed = refused.is_some_and(|error| !error.diagnostic().unwrap().is_not_offered());
            assert!(!is_missed, "the collector waits for {} of {version}", read.id);
        }
    }
}

/// Else a read of the scripted server finds nothing, and nobody sees that it's the script that has nothing.
#[test]
fn the_scripted_server_answers_every_statement_of_the_reads_that_a_schedule_can_have() {
    let mut unanswered = std::collections::BTreeMap::<_, BTreeSet<_>>::new();
    for read in DECLARED.iter().filter(|read| read.purpose == RecipePurpose::Baseline) {
        for release in Approved::EVERY.known() {
            let version: &'static str = release.first_version.leak();
            let server = server::Server { version, is_replica: false, troubles: server::Troubles::None };
            for sql in (read.statements)(Server { flavor: release.flavor, version }).unwrap() {
                if server.answer(&sql, server::Moment::default()).is_none() {
                    unanswered.entry(sql).or_default().insert(read.id);
                }
            }
        }
    }
    assert!(unanswered.is_empty(), "nobody has said what the server answers to {unanswered:#?}");
}

/// Nobody has seen the next release yet. Its server gets the statements of the newest one that is known.
#[test]
fn a_later_release_gets_the_statements_of_the_newest_known_one() {
    let newest = |flavor| Approved::EVERY.known().filter(|known| known.flavor == flavor).last().unwrap().first_version;
    for (flavor, later) in [(Flavor::Mysql, "99.0.0"), (Flavor::Mariadb, "99.0.0-MariaDB")] {
        for read in DECLARED {
            let sent = |version| (read.statements)(Server { flavor, version }).unwrap();
            assert_eq!(sent(later), sent(&newest(flavor)), "{}", read.id);
        }
    }
}

/// The policy signs the statements of the known releases. Those between them and all their builds get no other ones.
#[test]
fn every_version_that_a_read_goes_to_gets_only_signed_statements() {
    let mysql = (8..=10).flat_map(|major| (0..=9).map(move |minor| (Flavor::Mysql, major, minor, "")));
    let mariadb = (10..=13).flat_map(|major| (0..=11).map(move |minor| (Flavor::Mariadb, major, minor, "-MariaDB")));
    let mut covered = 0;
    let versions: Vec<_> = mysql
        .chain(mariadb)
        .flat_map(|(flavor, major, minor, suffix)| {
            (0..=46).map(move |build| (flavor, format!("{major}.{minor}.{build}{suffix}")))
        })
        .collect();
    for read in DECLARED.iter().filter(|read| read.is_guarded()) {
        let signed: BTreeSet<_> = read.guarded_templates().unwrap().into_iter().collect();
        for (flavor, version) in versions.iter().filter(|(flavor, version)| read.approved.covers(*flavor, version)) {
            let sent = (read.statements)(Server { flavor: *flavor, version }).unwrap();
            assert!(sent.iter().all(|sql| signed.contains(sql)), "{} on {version}", read.id);
            covered += 1;
        }
    }
    assert!(covered > 0);
}

#[test]
fn the_work_of_a_request_says_whether_the_request_ended_meanwhile() {
    let host = Host { version: "8.4.0", ..Default::default() };
    let why = |last: &[(&str, Value)]| {
        let after = request::bound(request::AFTER, host.version, Some(request::UUID), false, 100, true);
        let mut session = request::reader(after, Ok(vec![request::stage(&[])]), request::statement(last));
        let budget = progress::bounded_budget(&CollectionBudget::default());
        let read = complete(progress::current_request(&mut session, &host, 7, None, &budget)).unwrap();
        read.snapshot.coverage.why_partial
    };
    assert_eq!(why(&[]), None, "nothing is missing");
    assert_eq!(why(&[("event_id", 5u64.into())]), Some(WhyPartial::RequestsGone), "it runs another statement now");
}

/// The first half of the rows is for the summaries, and the histograms have the room that is left.
#[test]
fn a_list_of_distributions_says_when_the_server_had_more() {
    let host = Host { version: "8.4.0", ..Default::default() };
    let is_cut = |most: u32, found: u32| {
        let of = |number: u32, fields: &[(&str, Value)]| {
            let digest = named("digest", format!("{number:032x}"));
            digest.with_fields(&[("schema_name", "shop".into()), ("observed_at", AT.into())]).with_fields(fields)
        };
        let context = |at| request::bound(at, host.version, Some(request::UUID), false, 100, true).remove(0);
        let columns = workload::known_digest_columns().into_iter().map(|name| named("name", name)).collect();
        let half = most.div_ceil(2);
        let quantiles = [("quantile_95", 10u64.into()), ("quantile_99", 20u64.into())];
        let summaries = (0..found.min(half + 1)).map(|number| of(number, &quantiles)).collect();
        let bins = [("low_ps", 0u64.into()), ("high_ps", 10u64.into()), ("runs", 1u64.into())];
        let listed = found.min(half);
        let histograms = (0..listed.min(most - listed)).map(|number| of(number, &bins)).collect();
        let replies = [context(request::BEFORE), Ok(columns), Ok(summaries), Ok(histograms), context(request::AFTER)];
        let budget = CollectionBudget { max_snapshot_rows: most, ..Default::default() };
        let mut session = Read::with(replies.into());
        let (read, _) = complete(RuntimeDistributions.observe(&mut session, &host, &budget)).unwrap();
        let FrozenCapture::RuntimeDistributions { points, coverage, .. } = read else { panic!() };
        assert!(points.len() <= most as usize && coverage.len() == 2);
        coverage.iter().all(|source| source.stopped == Some(CollectionStop::RowLimit))
    };
    assert!(!is_cut(4, 2));
    assert!(is_cut(4, 3), "there are more digests than half of the rows");
    assert!(is_cut(3, 2), "the histogram of one digest has no room");
}

/// `docs/collector.md` names the releases of each read, in the same words as the refusal of another one.
#[test]
fn the_docs_name_the_releases_that_each_read_is_approved_for() {
    let line = |cells: Vec<String>| format!("| {} |\n", cells.join(" | "));
    let every: Vec<_> = Approved::EVERY.known().collect();
    let mut table = line(std::iter::once("Read".into()).chain(every.iter().map(ToString::to_string)).collect());
    table.push_str(&format!("|---|{}\n", "---|".repeat(every.len())));
    for read in DECLARED.iter().filter(|read| read.is_guarded()) {
        let known: Vec<_> = read.approved.known().collect();
        let approved = every.iter().map(|release| match known.iter().find(|own| own.release == release.release) {
            Some(own) if own == release => "yes".into(),
            Some(own) => format!("from {}", own.first_version),
            None => "no".into(),
        });
        table.push_str(&line(std::iter::once(format!("`{}`", read.id)).chain(approved).collect()));
    }
    let docs = include_str!("../../../../../../../../docs/collector.md");
    assert!(docs.contains(&table), "docs/collector.md needs this table:\n{table}");
}

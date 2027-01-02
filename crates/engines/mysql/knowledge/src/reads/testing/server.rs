//! A server that answers every scheduled read by the text of its statement. It has all troubles that its product can have,
//! or one of them, or each of them just below its limit.
use crate::{
    activity,
    conflict_losers::ConflictTrace,
    digest_history, galera, grants, group_replication, instance, jobs,
    lock_capture::{LATEST_INNODB_STATUS_SQL, printed_time_sql, table_queues::test_support as table_queues},
    lost_read, member_log,
    native_failures::error_log,
    operations,
    reads::{
        Flavor,
        capture::progress::test_support::{STARTED_SECOND, UID, UUID},
        native::{
            activity::{client_waits, test_support::consumers, unshown},
            group_replication::tests::{GROUP, layout},
            scheduled_events::test_support::event,
        },
        session::{Rec, VERSION_SQL, Value},
    },
    replica_writers, request_work, session_memory, thread_pool, workload,
};
use culprit_model::{UtcInstant, resources::LowSequenceHeadroom};

mod deadlock;
mod request;
pub use request::REQUEST_THREAD;

/// How a statement writes the name of the only database.
const DATABASE: &str = "'shop'";
/// So many reads with so many minutes between them show every trouble. Some of them need three lists.
pub const READS: u64 = 4;
/// The session that asks. A host over a real connection puts its own number there.
pub const ITS_READER: u64 = 90;
const SECONDS_APART: u64 = 5 * 60;
/// How long a server has run at the first read.
const FIRST_READ: u64 = 100;
const PURGE_LIMIT: u64 = 1_000_000;
/// It has the connections while others are refused.
pub const BUSY_APPLICATION: &str = "import";
/// It keeps the old row versions.
pub const IDLE_SESSION: &str = "42";
/// It has a thread of a pool while others wait for one.
const LONG_SESSION: &str = "43";
/// So many new ones between two reads are a trouble if the server only counts it.
const MANY: u64 = culprit_check_kit::incident_limit::NEW_ERRORS;
/// InnoDB has three such counters, and each is an incident of its own. A server with one trouble only has the first.
const MORE_INNODB_WAITS: &str = "InnodbWaits of another counter";
/// A part of each statement that finds nothing. The database has no tables, and nobody works in it.
const FINDS_NOTHING: [&str; 20] = [
    "FROM information_schema.TABLES",
    "FROM information_schema.STATISTICS",
    "SHOW WARNINGS",
    " AS statement_event,",
    "FROM (SELECT ID,STATE,TIME FROM ",
    "FROM information_schema.INNODB_LOCK_WAITS",
    "FROM performance_schema.data_lock_waits",
    "FROM performance_schema.events_waits_summary_global_by_event_name",
    "FROM performance_schema.file_summary_by_instance",
    "FROM performance_schema.table_io_waits_summary_by_table",
    // Only a question asks these.
    " AS started_without_offset,",
    "FROM information_schema.COLUMNS",
    "FROM information_schema.KEY_COLUMN_USAGE",
    "FROM information_schema.TABLE_CONSTRAINTS",
    "FROM information_schema.CHECK_CONSTRAINTS",
    "FROM information_schema.ROUTINES",
    "FROM information_schema.TRIGGERS",
    "FROM information_schema.PARTITIONS",
    "FROM information_schema.COLUMN_STATISTICS",
    "FROM mysql.column_stats",
];

#[derive(Clone, Copy, Debug)]
pub struct Server {
    pub version: &'static str,
    pub is_replica: bool,
    pub troubles: Troubles,
}

/// The troubles that a server gets. Each of the others stays just below its limit all the time.
#[derive(Clone, Copy, Debug)]
pub enum Troubles {
    None,
    Every,
    /// The kind of its incident.
    One(&'static str),
}

/// When a statement comes. All times but `started` are seconds since the server has started.
#[derive(Clone, Copy, Debug)]
pub struct Moment {
    /// In seconds since 1970.
    pub started: u64,
    pub up: u64,
    pub lasts_from: u64,
    pub over_from: u64,
    /// The two statements at the end of a read ask the same as those at the start, but later.
    pub millisecond: u64,
}

/// The first read is the last one without the troubles, and nobody repairs them.
impl Default for Moment {
    fn default() -> Self {
        Self::of_read(0)
    }
}

impl Moment {
    /// The first read has the number 0.
    pub fn of_read(number: u64) -> Self {
        let up = FIRST_READ + number * SECONDS_APART;
        Self { started: STARTED_SECOND, up, lasts_from: FIRST_READ, over_from: u64::MAX, millisecond: 0 }
    }

    pub(crate) fn text(self) -> String {
        at_millisecond((self.started + self.up) * 1_000 + self.millisecond)
    }

    /// For how many seconds until now the troubles have lasted that begin so late.
    fn after(self, late: u64) -> u64 {
        self.up.min(self.over_from).saturating_sub(self.lasts_from + late)
    }
}

fn at_millisecond(at: u64) -> String {
    UtcInstant::from_millis(at.try_into().unwrap()).unwrap().into_string()
}

impl Server {
    pub fn flavor(&self) -> Flavor {
        Flavor::of_version(self.version)
    }

    /// MariaDB says it with a word since 12.0.
    fn read_only(&self) -> Value {
        let major: u32 = self.version.split('.').next().and_then(|major| major.parse().ok()).unwrap();
        if self.flavor() == Flavor::Mariadb && major >= 12 {
            return if self.is_replica { "ON" } else { "OFF" }.into();
        }
        u64::from(self.is_replica).into()
    }

    /// The row that says which server this is.
    pub fn member(&self) -> Rec {
        self.identity(Moment::default())
    }

    fn has(&self, kind: &str) -> bool {
        match self.troubles {
            Troubles::None => false,
            Troubles::Every => true,
            Troubles::One(own) => own == kind,
        }
    }

    /// For how many seconds this trouble has lasted. `None` before it and after it.
    fn lasts(&self, kind: &str, at: Moment) -> Option<u64> {
        let lasts = self.has(kind) && at.up < at.over_from;
        lasts.then(|| at.up.checked_sub(at.lasts_from)).flatten()
    }

    /// Whether somebody has repaired it.
    fn is_repaired(&self, kind: &str, at: Moment) -> bool {
        self.has(kind) && at.up >= at.over_from
    }

    /// `None` if nobody has said what the server answers.
    pub fn answer(&self, sql: &str, at: Moment) -> Option<Vec<Rec>> {
        let rows = match sql {
            instance::PLATFORM_SQL
            | error_log::CONTEXT_SQL
            | group_replication::CONTEXT_SQL
            | galera::CONTEXT_SQL
            | thread_pool::CONFIGURATION_QUERY
            | VERSION_SQL => vec![self.identity(at)],
            _ if sql == lost_read::identify(self.flavor(), self.version)
                || sql == instance::connection_context_sql()
                || sql.contains(" AS native_member")
                || sql.contains(" AS uptime FROM ")
                || Some(sql) == instance::configuration_query(self.flavor(), self.version)
                || sql == instance::process_started_sql(self.flavor())
                || sql == jobs::configuration_query(self.flavor()) =>
            {
                vec![self.identity(at)]
            }
            grants::SHOW_GRANTS_SQL => {
                return Some(grants::test_support::answer("SELECT, PROCESS, REPLICATION CLIENT, REPLICA MONITOR"));
            }
            operations::GROUP_LAYOUT => layout(),
            thread_pool::GROUPS_QUERY => self.thread_groups(at),
            _ if [true, false].map(thread_pool::sessions::query).iter().any(|query| query == sql) => {
                vec![self.long_statement(at)]
            }
            workload::DIGEST_COLUMNS_QUERY => {
                Self::digest_columns().map(|name| Rec::from_values(vec![("name", name.into())])).collect()
            }
            workload::STATEMENT_CONSUMERS_SQL => {
                ["global_instrumentation", "thread_instrumentation", "statements_digest"]
                    .map(|name| Rec::from_values(vec![("name", name.into()), ("enabled", "YES".into())]))
                    .into()
            }
            _ if sql == error_log::query() => self.failures(at),
            _ if sql == member_log::query() => self.removals(at),
            // Two members changed the same rows, and the import was the one that had to give up.
            _ if sql == ConflictTrace::of(self.flavor()).query() => {
                vec![Rec::from_values(vec![("login", "import".into()), ("host", "10.0.0.7".into())])]
            }
            // Somebody wrote to the replica, and so the source's row was there already.
            _ if sql == replica_writers::logins_query(self.flavor()) => {
                vec![Rec::from_values(vec![("login", "import".into())])]
            }
            _ if sql.contains("SHOW GLOBAL ") => self.variables(sql, at),
            session_memory::CONSUMERS_SQL => consumers(true),
            _ if sql == activity::consumers_query(false) => consumers(true),
            // A new server records no stages.
            _ if sql == activity::consumers_query(true) => {
                let stages = [("name", "events_stages_current".into()), ("enabled", "NO".into())];
                consumers(true).into_iter().chain([Rec::from_values(stages.into())]).collect()
            }
            _ if sql == request_work::statement_query(self.flavor()) => self.its_statement(at),
            // A poll names its database. A statement without the name finds none of its sessions.
            _ if sql.contains(" AS statement_event,") && sql.contains(DATABASE) => self.sessions(at),
            _ if sql.contains("FROM (SELECT ID,STATE,TIME FROM ") && sql.contains(DATABASE) => {
                self.waits_for_clients(at)
            }
            // It can show every statement, so nobody has to ask it these.
            client_waits::STATES_SQL => vec![],
            _ if sql == unshown::running_statements_sql() => vec![],
            _ if table_queues::is_the_question(sql) => table_queues::nobody(),
            LATEST_INNODB_STATUS_SQL => vec![self.innodb_status(at)],
            _ if sql == printed_time_sql() => self.when_printed(at),
            _ if sql == operations::replication_query(self.flavor(), self.version) => vec![self.channel(at)],
            _ if sql.contains(" AS purge_limit") => self.innodb_metrics(at),
            _ if sql.contains(" AS of_busiest_host") => self.clients(at),
            _ if sql.contains(" AS surely") => self.open_transaction(at),
            _ if sql == jobs::events_query(self.flavor()) => self.events(at),
            _ if sql.contains(" AS member_state") => self.members(at),
            _ if sql.contains(" AS view_id") => vec![self.member_statistics(at)],
            _ if sql.contains(" AS next_value") => vec![self.sequence(at)],
            // It has fewer statements than any list has places.
            _ if sql.contains("SELECT MAX(IF(p0=") => {
                let places = (0..digest_history::KINDS).map(|kind| (format!("w{kind}"), Value::Null));
                let places: Vec<_> = places.chain([("took_us".into(), 200u64.into())]).collect();
                let places = places.iter().map(|(column, value)| (column.as_str(), value.clone()));
                vec![Rec::from_values(places.collect())]
            }
            _ if sql.contains(" AS counted_since_us") => vec![self.all_digests(at)],
            _ if sql.contains(" AS first_seen_us") => Digest::ALL.map(|digest| digest.row(self, at)).into(),
            _ if FINDS_NOTHING.iter().any(|part| sql.contains(part)) => vec![],
            _ => return super::super::recorded(sql, &at.text()),
        };
        Some(rows.into_iter().map(|row| row.selected_by(sql)).collect())
    }

    /// Each statement that asks which server this is selects some of these columns.
    fn identity(&self, at: Moment) -> Rec {
        let is_mysql = self.flavor() == Flavor::Mysql;
        let member = self.own_id();
        let field = if is_mysql { "server_uuid" } else { "server_uid" };
        Rec::from_values(vec![
            ("host", "db-1".into()),
            ("port", 3306u64.into()),
            ("member", member.as_str().into()),
            ("limit_ms", 20_000u64.into()),
            ("sending_seconds", 60u64.into()),
            ("database_name", "shop".into()),
            ("names_case", 0u64.into()),
            ("folded_name", "shop".into()),
            ("raised_name", Value::Null),
            ("server_id", 1u64.into()),
            ("server_name", "db-1".into()),
            ("connection_id", ITS_READER.into()),
            ("version", self.version.into()),
            ("login", "culprit_reader@%".into()),
            ("performance_schema", 1u64.into()),
            ("read_only", self.read_only()),
            ("innodb_read_only", 0u64.into()),
            ("observed_at", at.text().into()),
            ("native_member", member.as_str().into()),
            (field, member.as_str().into()),
            ("observed_second", (at.started + at.up).into()),
            ("uptime", at.up.into()),
            ("log_error_services", "log_filter_internal; log_sink_internal".into()),
            ("plugin_status", "ACTIVE".into()),
            ("group_id", GROUP.into()),
            ("wsrep_on", "ON".into()),
            ("node_name", "db-1".into()),
            ("event_scheduler", "ON".into()),
            ("session_time_zone", "+00:00".into()),
            ("handling", "pool-of-threads".into()),
            ("groups_configured", "2".into()),
            ("groups_visible", 1u64.into()),
        ])
    }

    /// Servers with different troubles are different servers.
    fn own_id(&self) -> String {
        let id = if self.flavor() == Flavor::Mysql { UUID } else { UID };
        let Troubles::One(kind) = self.troubles else { return id.into() };
        let number = kind.bytes().fold(0u64, |number, letter| number * 31 % 0xffff_ffff + u64::from(letter));
        let (start, end) = if self.flavor() == Flavor::Mysql { (&id[..24], "") } else { (&id[..8], &id[20..]) };
        format!("{start}{number:012x}{end}")
    }

    /// What the server counts of a trouble that it only counts. It happens every five minutes, all at once.
    fn count(&self, kind: &str, at: Moment) -> u64 {
        let times = |until: u64| at.up.min(until) / SECONDS_APART;
        if !self.has(kind) {
            return times(u64::MAX) * (MANY - 1);
        }
        times(at.lasts_from) * (MANY - 1) + (times(at.over_from) - times(at.lasts_from)) * MANY
    }

    /// The names that the statement lists, each with its value.
    fn variables(&self, sql: &str, at: Moment) -> Vec<Rec> {
        let row = |name: &str| {
            let value = self.variable(name, at)?;
            Some(Rec::from_values(vec![("variable_name", name.into()), ("value", value.into())]))
        };
        sql.split('\'').skip(1).step_by(2).filter_map(row).collect()
    }

    fn variable(&self, name: &str, at: Moment) -> Option<String> {
        // The cluster first refuses writes, then the node loses it, and then it finds too few others.
        let (connected, component) = if self.lasts("GaleraNonPrimary", at) >= Some(3 * SECONDS_APART) {
            ("ON", "non-Primary")
        } else if self.lasts("GaleraDisconnected", at) >= Some(2 * SECONDS_APART) {
            ("OFF", "Disconnected")
        } else {
            ("ON", "Primary")
        };
        Some(match name {
            "max_connections" => "151".into(),
            "read_only" => if self.is_replica { "ON" } else { "OFF" }.into(),
            "super_read_only" if self.flavor() == Flavor::Mysql => "OFF".into(),
            operations::REFUSALS => self.count("ConnectionRefusals", at).to_string(),
            "wsrep_local_cert_failures" => self.count("ReplicationMemberChange", at).to_string(),
            operations::FLUSH_AGE | "Uptime" => at.up.to_string(),
            "wsrep_ready" => if component == "Primary" { "ON" } else { "OFF" }.into(),
            "wsrep_connected" => connected.into(),
            "wsrep_local_state" => "4".into(),
            "wsrep_cluster_status" => component.into(),
            "wsrep_local_state_comment" => "Synced".into(),
            "wsrep_cluster_state_uuid" | "wsrep_local_state_uuid" | "wsrep_gcomm_uuid" => GROUP.into(),
            "wsrep_flow_control_paused" => "0.000000".into(),
            _ if name.starts_with("wsrep_") || name.starts_with("Threads_") => "3".into(),
            _ => return None,
        })
    }

    /// A receiver that tries to connect again and fails with another error each time is no trouble yet. In MySQL it is the
    /// applier that stops. In MariaDB the source refuses the login of the receiver, which goes on trying.
    fn channel(&self, at: Moment) -> Rec {
        self.channel_called("orders", at)
    }

    pub(in crate::reads) fn channel_called(&self, name: &str, at: Moment) -> Rec {
        const KIND: &str = "ChannelStopped";
        const RUNS: (&str, u64) = ("Yes", 0);
        /// So no read gets the error of the one before: they are never seven minutes apart.
        const EACH_MINUTE: [u64; 7] = [2003, 2013, 2005, 2006, 1040, 1158, 2002];
        let (receiver, applier) = match self.lasts(KIND, at) {
            Some(_) if self.flavor() == Flavor::Mysql => (RUNS, ("No", 1062)),
            Some(_) => (("Connecting", 1045), RUNS),
            None if self.is_repaired(KIND, at) => (RUNS, RUNS),
            None => (("Connecting", EACH_MINUTE[(at.up / 60 % 7) as usize]), RUNS),
        };
        let codes = [("Last_IO_Errno", Value::UInt(receiver.1)), ("Last_SQL_Errno", Value::UInt(applier.1))];
        let channel = if self.flavor() == Flavor::Mysql { "Channel_Name" } else { "Connection_name" };
        // MariaDB has a command with the new name, and its columns kept the old ones.
        let names = match operations::replication_query(self.flavor(), self.version) {
            "SHOW REPLICA STATUS" => {
                ["Source_Host", "Source_User", "Replica_IO_Running", "Replica_SQL_Running", "Seconds_Behind_Source"]
            }
            _ => ["Master_Host", "Master_User", "Slave_IO_Running", "Slave_SQL_Running", "Seconds_Behind_Master"],
        };
        let values = ["source.example.invalid".into(), "repl".into(), receiver.0.into(), applier.0.into(), Value::Null];
        let states = [(channel, name.into())].into_iter().chain(names.into_iter().zip(values));
        let sizes = [("SQL_Delay", Value::UInt(0)), ("Relay_Log_Space", Value::UInt(42))];
        Rec::from_values(states.chain(sizes).chain(codes).collect())
    }

    /// The old versions pass the limit after the first read. In a healthy server they reach it.
    fn innodb_metrics(&self, at: Moment) -> Vec<Rec> {
        let member = self.own_id();
        let history = PURGE_LIMIT + u64::from(self.lasts("InnodbPurgeBacklog", at) > Some(0));
        let counter = if self.flavor() == Flavor::Mysql { "counter" } else { "value" };
        let metric = |name: &'static str, value: u64, native_type: &'static str| {
            let is_history = name == operations::INNODB_HISTORY_LENGTH;
            Rec::from_values(vec![
                ("name", name.into()),
                ("value", value.into()),
                ("native_type", native_type.into()),
                ("enabled", "1".into()),
                ("count_reset", value.into()),
                ("enabled_at", at_millisecond(at.started * 1_000).into()),
                ("reset_at", Value::Null),
                ("observed_at", at.text().into()),
                ("member", member.as_str().into()),
                ("purge_limit", if is_history { PURGE_LIMIT.into() } else { Value::Null }),
            ])
        };
        vec![
            metric("lock_deadlocks", 0, counter),
            metric("lock_timeouts", self.count(MORE_INNODB_WAITS, at), counter),
            metric(operations::INNODB_HISTORY_LENGTH, history, "value"),
            metric("log_waits", self.count("InnodbWaits", at), "status_counter"),
            metric("buffer_pool_wait_free", self.count(MORE_INNODB_WAITS, at), "status_counter"),
        ]
    }

    /// One application has more than half of the connections that the server allows. In a healthy server it has half.
    fn clients(&self, at: Moment) -> Vec<Rec> {
        let client = |application: &str, connections: u64| {
            Rec::from_values(vec![
                ("login", "shop".into()),
                ("application", application.into()),
                ("connections", connections.into()),
                ("busiest_host", "10.0.0.7".into()),
                ("of_busiest_host", connections.into()),
                ("names", "shown".into()),
                ("allowed", 100u64.into()),
                ("open_now", 100u64.into()),
                ("most_open", 100u64.into()),
                ("most_open_at", Value::Null),
            ])
        };
        let of_the_largest = 50 + u64::from(self.lasts("ConnectionRefusals", at).is_some());
        vec![client(BUSY_APPLICATION, of_the_largest), client("web", 100 - of_the_largest)]
    }

    /// It has read once and does nothing since. The server only looks for it while it has too many old versions.
    fn open_transaction(&self, at: Moment) -> Vec<Rec> {
        let Some(seconds @ 1..) = self.lasts("InnodbPurgeBacklog", at) else { return vec![] };
        vec![Rec::from_values(vec![
            ("id", 421u64.into()),
            ("session_id", IDLE_SESSION.into()),
            ("surely", 1u64.into()),
            // The old versions pile up behind it for a while before they pass the limit.
            ("seconds", (20 * 60 + seconds).into()),
            ("idle", 1u64.into()),
            ("login", "report".into()),
            ("host", "10.0.0.8".into()),
            ("db", "shop".into()),
            ("application", "nightly".into()),
            ("row_waits_now", 0u64.into()),
        ])]
    }

    /// The first one ran last night. The other one is switched off.
    fn events(&self, at: Moment) -> Vec<Rec> {
        let server = [
            ("source_connection_id", ITS_READER.into()),
            ("source_member", self.own_id().into()),
            ("source_read_only", self.read_only()),
            ("source_innodb_read_only", 0u64.into()),
            ("source_scheduler", "ON".into()),
            ("observed_at", at.text().into()),
        ];
        let made =
            [("created", "2019-06-01T10:00:00.000000".into()), ("last_altered", "2019-06-01T10:00:00.000000".into())];
        let runs = [
            ("status", "ENABLED".into()),
            ("starts", "2019-06-01T22:00:00.000000".into()),
            ("last_started", "2019-12-31T22:00:00.000000".into()),
        ];
        let event = |name| event(name).with_fields(&server).with_fields(&made);
        vec![event("close_the_day").with_fields(&runs), event("forget_sessions")]
    }

    /// The column is nearly full in any case, but it only counts when the last numbers are left. Whoever repairs it makes
    /// the column larger.
    fn sequence(&self, at: Moment) -> Rec {
        const KIND: &str = "AutoIncrementBoundary";
        let is_larger = self.is_repaired(KIND, at);
        let left =
            u64::from(LowSequenceHeadroom::FEW_STEPS_LIMIT) + u64::from(self.lasts(KIND, at).is_none() && !is_larger);
        Rec::from_values(vec![
            ("name", "shop.orders.id".into()),
            ("table_name", "shop.orders".into()),
            ("next_value", (i32::MAX as u64 - left).to_string().into()),
            ("column_type", if is_larger { "bigint" } else { "int" }.into()),
            ("step", "1".into()),
            ("unopened", Value::Null),
        ])
    }

    /// The receiver of a channel can't connect to its source and tries again each minute, five times in all.
    /// https://bugs.mysql.com/bug.php?id=113777 has such an entry.
    fn failures(&self, at: Moment) -> Vec<Rec> {
        let times = if self.has("LoggedFailure") { 5 } else { 4 };
        let first = at.lasts_from + 10;
        let entry = |number: u64| {
            Rec::from_values(vec![
                ("logged_microseconds", ((at.started + first + number * 60) * 1_000_000).into()),
                ("thread_id", Value::UInt(5)),
                ("priority", "Error".into()),
                ("error_code", "MY-010584".into()),
                ("subsystem", "Repl".into()),
            ])
        };
        (0..times).filter(|number| first + number * 60 <= at.up).map(entry).collect()
    }

    /// What the server logs when its group takes a member out.
    /// https://dev.mysql.com/doc/mysql-errors/8.4/en/server-error-reference.html#error_er_grp_rpl_member_removed
    fn removals(&self, at: Moment) -> Vec<Rec> {
        if self.lasts("GroupMemberGone", at) <= Some(0) {
            return vec![];
        }
        let text = "Plugin group_replication reported: 'Members removed from the group: db-2:3306'";
        vec![Rec::from_values(vec![
            ("logged_microseconds", ((at.started + at.lasts_from + 1) * 1_000_000).into()),
            ("error_code", "MY-011499".into()),
            ("message", text.into()),
        ])]
    }

    /// One member doesn't answer any more, and another one is gone. In the end the server itself has stopped with an error
    /// and sees nobody else. In a healthy group one member is missing for a minute, because its server starts again.
    fn members(&self, at: Moment) -> Vec<Rec> {
        const LATE: u64 = (READS - 1) * SECONDS_APART;
        let has_begun = |kind| self.lasts(kind, at) > Some(0);
        let since = at.up.checked_sub(at.lasts_from + LATE);
        let starts_again = !self.has("GroupMemberGone") && since.is_some_and(|since| since < 60);
        let mut states = vec!["ONLINE", if has_begun("GroupMemberUnreachable") { "UNREACHABLE" } else { "ONLINE" }];
        if !starts_again && !has_begun("GroupMemberGone") {
            states.push("ONLINE");
        }
        if self.lasts("GroupMemberError", at) >= Some(LATE) {
            states = vec!["ERROR"];
        }
        let member = |(number, state): (usize, &&'static str)| {
            let id = if number == 0 { self.own_id() } else { format!("f54a461c-0001-4000-8000-00000000001{number}") };
            self.group_row(&id, at).with_fields(&[
                ("member_state", (*state).into()),
                ("member_address", format!("db-{number}:3306").into()),
                ("member_role", if number == 0 { "PRIMARY" } else { "SECONDARY" }.into()),
                ("member_version", self.version.into()),
            ])
        };
        states.iter().enumerate().map(member).collect()
    }

    fn member_statistics(&self, at: Moment) -> Rec {
        let counts = [
            "certification_queue",
            "checked",
            "conflicts",
            "rows_validating",
            "applier_queue",
            "remote_applied",
            "local_proposed",
        ];
        let rollbacks =
            [("view_id", "view-1".into()), ("local_rollback", self.count("ReplicationMemberChange", at).into())];
        let fields: Vec<_> = counts.map(|name| (name, 0u64.into())).into_iter().chain(rollbacks).collect();
        self.group_row(&self.own_id(), at).with_fields(&fields)
    }

    fn group_row(&self, member: &str, at: Moment) -> Rec {
        Rec::from_values(vec![
            ("observer_id", self.own_id().into()),
            ("group_id", GROUP.into()),
            ("member_id", member.into()),
            ("channel", "group_replication_applier".into()),
            ("observed_at", at.text().into()),
        ])
    }

    /// Four requests that wait in a stalled group are no crowd yet.
    fn thread_groups(&self, at: Moment) -> Vec<Rec> {
        const KIND: &str = "ThreadPoolGroupStalled";
        let queued = match self.lasts(KIND, at) {
            Some(_) => 5,
            None if self.is_repaired(KIND, at) => 0,
            None => 4,
        };
        let group = |id: u64, queued: u64| {
            Rec::from_values(vec![
                ("group_id", id.into()),
                ("active_threads", 1u64.into()),
                ("standby_threads", 0u64.into()),
                ("queue_length", queued.into()),
                ("is_stalled", u64::from(queued > 0).into()),
            ])
        };
        vec![group(1, queued), group(0, 0)]
    }

    /// It has a thread of the group in which the requests wait.
    fn long_statement(&self, at: Moment) -> Rec {
        let seconds = 120 + self.lasts("ThreadPoolGroupStalled", at).unwrap_or(0);
        Rec::from_values(vec![
            ("group_id", 1u64.into()),
            ("session_id", LONG_SESSION.into()),
            ("login", "report".into()),
            ("host", "10.0.0.7".into()),
            ("db", "shop".into()),
            ("application", "exporter".into()),
            ("state", "Sending data".into()),
            ("running_ms", (seconds * 1_000).into()),
            ("query_id", "7001".into()),
            ("sql_text", "SELECT SUM(total) FROM orders WHERE customer = 'ada@example.com'".into()),
            ("is_cut", 0u64.into()),
        ])
    }

    fn digest_columns() -> impl Iterator<Item = String> {
        // Only some releases of MySQL count this one.
        workload::known_digest_columns().into_iter().filter(|name| name != "SUM_CPU_TIME")
    }

    fn all_digests(&self, at: Moment) -> Rec {
        let digests = Digest::ALL.map(|digest| digest.counted(self, at));
        let sum = |column: &str| digests.iter().map(|counted| counted.value(column)).sum::<u64>();
        let sums: Vec<_> = Self::digest_columns().map(|column| (column.to_ascii_lowercase(), sum(&column))).collect();
        let sums: Vec<_> = sums.iter().map(|(column, sum)| (column.as_str(), sum.to_string().into())).collect();
        Rec::from_values(vec![
            ("statements", (Digest::ALL.len() as u64).into()),
            ("calls", 0u64.into()),
            ("counted_since_us", Digest::FIRST_SEEN.into()),
            ("took_us", 200u64.into()),
        ])
        .with_fields(&sums)
    }
}

/// The statements that the server counts.
#[derive(Clone, Copy)]
enum Digest {
    /// It's always as fast.
    Steady,
    /// It gets much slower after the second read and stays so until the end of the troubles. It also runs often enough to
    /// matter, or nearly so.
    Slower,
    /// It runs more than twice as often while its trouble lasts. Then it needs 480 seconds of an hour, and else 215.
    Busy,
    /// More than two in a hundred of its runs fail while its trouble lasts, and else nearly one in a hundred.
    Failing,
}

struct Counted {
    calls: u64,
    milliseconds: u64,
    rows_examined: u64,
    errors: u64,
}

impl Digest {
    const ALL: [Self; 4] = [Self::Steady, Self::Slower, Self::Busy, Self::Failing];
    /// Long before the server has started, in microseconds.
    const FIRST_SEEN: u64 = 1_500_000_000_000_000;

    fn id(self) -> &'static str {
        match self {
            Self::Steady => "0123456789abcdef0123456789abcdef",
            Self::Slower => "123456789abcdef0123456789abcdef0",
            Self::Busy => "23456789abcdef0123456789abcdef01",
            Self::Failing => "3456789abcdef0123456789abcdef012",
        }
    }

    /// The server writes it like this, whatever its values were.
    fn sql(self) -> &'static str {
        match self {
            Self::Steady | Self::Slower => "SELECT `name` FROM `orders` WHERE `id` = ?",
            Self::Busy => "UPDATE `orders` SET `state` = ? WHERE `id` = ?",
            Self::Failing => "INSERT INTO `orders` ( `id` , `name` ) VALUES (...)",
        }
    }

    fn counted(self, server: &Server, at: Moment) -> Counted {
        // 39 ms more for each run are 468 seconds of an hour, or 234.
        let runs_between_reads = if server.has("MysqlDigestRegression") { 1_000 } else { 500 };
        let counted = |seconds: u64, between_reads: u64| seconds * between_reads / SECONDS_APART;
        let more = |kind: &str, between_reads: u64| {
            if server.has(kind) { counted(at.after(0), between_reads) } else { 0 }
        };
        match self {
            Self::Steady | Self::Slower => {
                let calls = counted(at.up, runs_between_reads);
                let slow = match self {
                    // The slow runs of five minutes come together, so no read sees only some of them.
                    Self::Slower => at.after(SECONDS_APART) / SECONDS_APART * runs_between_reads,
                    _ => 0,
                };
                // It reads forty rows for each one that it needed before.
                let worked = calls - slow + slow * 40;
                Counted { calls, milliseconds: worked, rows_examined: worked, errors: 0 }
            }
            Self::Busy => {
                let calls = counted(at.up, 17_900) + more("HeavyStatement", 22_100);
                Counted { calls, milliseconds: calls, rows_examined: calls, errors: 0 }
            }
            Self::Failing => {
                let calls = counted(at.up, 2_000);
                let errors = counted(at.up, 19) + more("FailingStatement", 25);
                Counted { calls, milliseconds: calls, rows_examined: calls, errors }
            }
        }
    }

    fn row(self, server: &Server, at: Moment) -> Rec {
        let counted = self.counted(server, at);
        let columns = Server::digest_columns().map(|column| (column.to_ascii_lowercase(), counted.value(&column)));
        let columns: Vec<_> = columns.collect();
        let counters: Vec<_> = columns.iter().map(|(column, value)| (column.as_str(), (*value).into())).collect();
        Rec::from_values(counters).with_fields(&[
            ("digest", self.id().into()),
            ("schema_name", "shop".into()),
            ("observed_at", at.text().into()),
            ("first_seen_us", Self::FIRST_SEEN.into()),
            ("took_us", 200u64.into()),
            ("sql_text", self.sql().into()),
            ("source_text_bytes", (self.sql().len() as u64).into()),
        ])
    }
}

impl Counted {
    fn value(&self, column: &str) -> u64 {
        match column {
            "COUNT_STAR" | "SUM_ROWS_SENT" => self.calls,
            "SUM_ROWS_EXAMINED" => self.rows_examined,
            "SUM_TIMER_WAIT" => self.milliseconds * 1_000_000_000,
            "SUM_ERRORS" => self.errors,
            _ => 0,
        }
    }
}

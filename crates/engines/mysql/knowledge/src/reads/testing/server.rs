//! A server that answers every scheduled read by the text of its statement. It has either all troubles that its product can
//! have, or each of them just below its limit.
use crate::{
    galera, grants, group_replication, instance,
    native_failures::error_log,
    operations,
    reads::{
        Flavor,
        capture::progress::test_support::{STARTED_SECOND, UID, UUID},
        native::group_replication::tests::{GROUP, layout},
        session::{Rec, Value},
    },
    thread_pool, workload,
};
use culprit_model::{UtcInstant, resources::LowSequenceHeadroom};

/// So many reads with so many minutes between them show every trouble. Some of them need three lists.
pub const READS: u64 = 4;
const MINUTES_APART: u64 = 5;
const PURGE_LIMIT: u64 = 1_000_000;
/// It has the connections while others are refused.
pub const BUSY_APPLICATION: &str = "import";
/// It keeps the old row versions.
pub const IDLE_SESSION: &str = "42";
/// So many new ones between two reads are a trouble if the server only counts it.
const MANY: u64 = culprit_check_kit::incident_limit::NEW_ERRORS;

#[derive(Clone, Copy, Debug)]
pub struct Server {
    pub version: &'static str,
    pub is_replica: bool,
    pub in_trouble: bool,
}

/// When a statement comes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Moment {
    /// The first read has the number 0.
    pub read: u64,
    /// The two statements at the end of a read ask the same as those at the start, but later.
    pub is_over: bool,
}

impl Moment {
    fn seconds(self) -> u64 {
        self.read * MINUTES_APART * 60
    }

    fn text(self) -> String {
        let second = (STARTED_SECOND + 100 + self.seconds()) * 1_000;
        at_millisecond(if self.is_over { second + 800 } else { second })
    }
}

fn at_millisecond(at: u64) -> String {
    UtcInstant::from_millis(at.try_into().unwrap()).unwrap().into_string()
}

impl Server {
    pub fn flavor(&self) -> Flavor {
        Flavor::of_version(self.version)
    }

    /// The row that says which server this is.
    pub fn member(&self) -> Rec {
        self.identity(Moment::default())
    }

    pub fn answer(&self, sql: &str, at: Moment) -> Vec<Rec> {
        let rows = match sql {
            instance::PLATFORM_SQL
            | error_log::CONTEXT_SQL
            | group_replication::CONTEXT_SQL
            | galera::CONTEXT_SQL
            | thread_pool::CONFIGURATION_QUERY => vec![self.identity(at)],
            _ if sql == instance::connection_context_sql()
                || sql.contains(" AS native_member")
                || Some(sql) == instance::configuration_query(self.flavor(), self.version)
                || sql == instance::process_started_sql(self.flavor()) =>
            {
                vec![self.identity(at)]
            }
            grants::SHOW_GRANTS_SQL => {
                return grants::test_support::answer("SELECT, PROCESS, REPLICATION CLIENT, REPLICA MONITOR");
            }
            operations::GROUP_LAYOUT => layout(),
            thread_pool::GROUPS_QUERY => self.thread_groups(),
            workload::DIGEST_COLUMNS_QUERY => {
                Self::digest_columns().map(|name| Rec::from_values(vec![("name", name.into())])).collect()
            }
            workload::STATEMENT_CONSUMERS_SQL => {
                ["global_instrumentation", "thread_instrumentation", "statements_digest"]
                    .map(|name| Rec::from_values(vec![("name", name.into()), ("enabled", "YES".into())]))
                    .into()
            }
            _ if sql == error_log::query() => self.failures(at),
            _ if sql.contains("SHOW GLOBAL ") => self.variables(sql, at),
            _ if sql == operations::replication_query(self.flavor(), self.version) => vec![self.channel()],
            _ if sql.contains(" AS purge_limit") => self.innodb_metrics(at),
            _ if sql.contains(" AS of_busiest_host") => self.clients(),
            _ if sql.contains(" AS surely") => self.open_transaction(at),
            _ if sql.contains(" AS member_state") => self.members(at),
            _ if sql.contains(" AS view_id") => vec![self.member_statistics(at)],
            _ if sql.contains(" AS next_value") => vec![self.sequence()],
            _ if sql.contains(" AS counted_since_us") => vec![self.all_digests(at)],
            _ if sql.contains(" AS first_seen_us") => Digest::ALL.map(|digest| digest.row(self.in_trouble, at)).into(),
            _ => vec![],
        };
        rows.into_iter().map(|row| row.selected_by(sql)).collect()
    }

    /// Each statement that asks which server this is selects some of these columns.
    fn identity(&self, at: Moment) -> Rec {
        let is_mysql = self.flavor() == Flavor::Mysql;
        let (member, field) = if is_mysql { (UUID, "server_uuid") } else { (UID, "server_uid") };
        Rec::from_values(vec![
            ("database_name", "shop".into()),
            ("names_case", 0u64.into()),
            ("server_id", 1u64.into()),
            ("server_name", "db-1".into()),
            ("connection_id", 90u64.into()),
            ("version", self.version.into()),
            ("login", "culprit_reader@%".into()),
            ("performance_schema", 1u64.into()),
            ("read_only", u64::from(self.is_replica).into()),
            ("innodb_read_only", 0u64.into()),
            ("observed_at", at.text().into()),
            ("native_member", member.into()),
            (field, member.into()),
            ("observed_second", (STARTED_SECOND + 100 + at.seconds()).into()),
            ("uptime", (100 + at.seconds()).into()),
            ("log_error_services", "log_filter_internal; log_sink_internal".into()),
            ("plugin_status", "ACTIVE".into()),
            ("group_id", GROUP.into()),
            ("wsrep_on", "ON".into()),
            ("handling", "pool-of-threads".into()),
            ("groups_configured", "2".into()),
            ("groups_visible", 1u64.into()),
        ])
    }

    /// What the server counts of a trouble that it only counts.
    fn count(&self, at: Moment) -> u64 {
        at.read * if self.in_trouble { MANY } else { MANY - 1 }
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
        let (connected, component) = match at.read {
            2 if self.in_trouble => ("OFF", "Disconnected"),
            3 if self.in_trouble => ("ON", "non-Primary"),
            _ => ("ON", "Primary"),
        };
        Some(match name {
            "max_connections" => "151".into(),
            operations::REFUSALS | "wsrep_local_cert_failures" => self.count(at).to_string(),
            operations::FLUSH_AGE | "Uptime" => (100 + at.seconds()).to_string(),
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

    /// A receiver that tries to connect again is no trouble yet.
    fn channel(&self) -> Rec {
        let (receiver, applier) = if self.in_trouble { ("Yes", "No") } else { ("Connecting", "Yes") };
        let error = |state: &str, code: u64| Value::UInt(if state == "Yes" { 0 } else { code });
        let codes = [("Last_IO_Errno", error(receiver, 2003)), ("Last_SQL_Errno", error(applier, 1062))];
        let states = match self.flavor() {
            Flavor::Mysql => vec![
                ("Channel_Name", "orders".into()),
                ("Source_Host", "source.example.invalid".into()),
                ("Replica_IO_Running", receiver.into()),
                ("Replica_SQL_Running", applier.into()),
                ("Seconds_Behind_Source", Value::Null),
            ],
            Flavor::Mariadb => vec![
                ("Connection_name", "orders".into()),
                ("Master_Host", "source.example.invalid".into()),
                ("Slave_IO_Running", receiver.into()),
                ("Slave_SQL_Running", applier.into()),
                ("Seconds_Behind_Master", Value::Null),
            ],
        };
        let sizes = [("SQL_Delay", Value::UInt(0)), ("Relay_Log_Space", Value::UInt(42))];
        Rec::from_values(states.into_iter().chain(sizes).chain(codes).collect())
    }

    /// The old versions pass the limit after the first read. In a healthy server they reach it.
    fn innodb_metrics(&self, at: Moment) -> Vec<Rec> {
        let (is_mysql, member) = match self.flavor() {
            Flavor::Mysql => (true, UUID),
            Flavor::Mariadb => (false, UID),
        };
        let history = PURGE_LIMIT + u64::from(self.in_trouble && at.read > 0);
        let counter = if is_mysql { "counter" } else { "value" };
        let metric = |name: &'static str, value: u64, native_type: &'static str| {
            let is_history = name == operations::INNODB_HISTORY_LENGTH;
            Rec::from_values(vec![
                ("name", name.into()),
                ("value", value.into()),
                ("native_type", native_type.into()),
                ("enabled", "1".into()),
                ("count_reset", value.into()),
                ("enabled_at", at_millisecond(STARTED_SECOND * 1_000).into()),
                ("reset_at", Value::Null),
                ("observed_at", at.text().into()),
                ("member", member.into()),
                ("purge_limit", if is_history { PURGE_LIMIT.into() } else { Value::Null }),
            ])
        };
        vec![
            metric("lock_deadlocks", 0, counter),
            metric("lock_timeouts", self.count(at), counter),
            metric(operations::INNODB_HISTORY_LENGTH, history, "value"),
            metric("log_waits", self.count(at), "status_counter"),
            metric("buffer_pool_wait_free", self.count(at), "status_counter"),
        ]
    }

    /// One application has more than half of the connections that the server allows. In a healthy server it has half.
    fn clients(&self) -> Vec<Rec> {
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
        let of_the_largest = 50 + u64::from(self.in_trouble);
        vec![client(BUSY_APPLICATION, of_the_largest), client("web", 100 - of_the_largest)]
    }

    /// It has read once and does nothing since. The server only looks for it while it has too many old versions.
    fn open_transaction(&self, at: Moment) -> Vec<Rec> {
        if !self.in_trouble || at.read == 0 {
            return vec![];
        }
        vec![Rec::from_values(vec![
            ("id", "421".into()),
            ("session_id", IDLE_SESSION.into()),
            ("surely", 1u64.into()),
            ("seconds", (90 + at.seconds()).into()),
            ("idle", 1u64.into()),
            ("login", "report".into()),
            ("host", "10.0.0.8".into()),
            ("db", "shop".into()),
            ("application", "nightly".into()),
            ("row_waits_now", 0u64.into()),
        ])]
    }

    /// The column is nearly full in both cases, but it only counts when the last numbers are left.
    fn sequence(&self) -> Rec {
        let left = u64::from(LowSequenceHeadroom::FEW_STEPS_LIMIT) + u64::from(!self.in_trouble);
        Rec::from_values(vec![
            ("name", "shop.orders.id".into()),
            ("table_name", "shop.orders".into()),
            ("next_value", (i32::MAX as u64 - left).to_string().into()),
            ("column_type", "int".into()),
            ("step", "1".into()),
            ("unopened", Value::Null),
        ])
    }

    /// The same error five times after the first read.
    fn failures(&self, at: Moment) -> Vec<Rec> {
        let times = if self.in_trouble { 5 } else { 4 };
        let entry = |number: u64| {
            Rec::from_values(vec![
                ("logged_microseconds", ((STARTED_SECOND + 200 + number) * 1_000_000).into()),
                ("thread_id", Value::UInt(0)),
                ("priority", "Error".into()),
                ("error_code", "MY-010914".into()),
                ("subsystem", "Server".into()),
            ])
        };
        if at.read == 0 { vec![] } else { (0..times).map(entry).collect() }
    }

    /// One member doesn't answer any more, and another one is gone. In the end the server itself has stopped with an error
    /// and sees nobody else. In a healthy group one member is missing in one list, because its server starts again.
    fn members(&self, at: Moment) -> Vec<Rec> {
        const LAST: u64 = READS - 1;
        let states: &[&str] = match (self.in_trouble, at.read) {
            (true, LAST) => &["ERROR"],
            (false, LAST) => &["ONLINE", "ONLINE"],
            (true, 1..) => &["ONLINE", "UNREACHABLE"],
            _ => &["ONLINE", "ONLINE", "ONLINE"],
        };
        let member = |(number, state): (usize, &&str)| {
            let id = if number == 0 { UUID.into() } else { format!("f54a461c-0001-4000-8000-00000000001{number}") };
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
        let rollbacks = [("view_id", "view-1".into()), ("local_rollback", self.count(at).into())];
        let fields: Vec<_> = counts.map(|name| (name, 0u64.into())).into_iter().chain(rollbacks).collect();
        self.group_row(UUID, at).with_fields(&fields)
    }

    fn group_row(&self, member: &str, at: Moment) -> Rec {
        Rec::from_values(vec![
            ("observer_id", UUID.into()),
            ("group_id", GROUP.into()),
            ("member_id", member.into()),
            ("channel", "group_replication_applier".into()),
            ("observed_at", at.text().into()),
        ])
    }

    /// Four requests that wait in a stalled group are no crowd yet.
    fn thread_groups(&self) -> Vec<Rec> {
        let group = |id: u64, queued: u64| {
            Rec::from_values(vec![
                ("group_id", id.into()),
                ("active_threads", 1u64.into()),
                ("standby_threads", 0u64.into()),
                ("queue_length", queued.into()),
                ("is_stalled", u64::from(queued > 0).into()),
            ])
        };
        vec![group(1, if self.in_trouble { 5 } else { 4 }), group(0, 0)]
    }

    fn digest_columns() -> impl Iterator<Item = String> {
        // Only some releases of MySQL count this one.
        workload::known_digest_columns().into_iter().filter(|name| name != "SUM_CPU_TIME")
    }

    fn all_digests(&self, at: Moment) -> Rec {
        let digests = Digest::ALL.map(|digest| digest.counted(self.in_trouble, at));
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

/// A statement that is always as fast, and one that gets much slower after the second read. That one also runs often
/// enough to matter, or nearly so.
#[derive(Clone, Copy)]
enum Digest {
    Steady,
    Slower,
}

struct Counted {
    calls: u64,
    milliseconds: u64,
}

impl Digest {
    const ALL: [Self; 2] = [Self::Steady, Self::Slower];
    /// Long before the server has started, in microseconds.
    const FIRST_SEEN: u64 = 1_500_000_000_000_000;

    fn id(self) -> &'static str {
        match self {
            Self::Steady => "0123456789abcdef0123456789abcdef",
            Self::Slower => "123456789abcdef0123456789abcdef0",
        }
    }

    fn counted(self, in_trouble: bool, at: Moment) -> Counted {
        // 39 ms more for each run are 468 seconds of an hour, or 234.
        let runs = if in_trouble { 1_000 } else { 500 };
        let slow_reads = match self {
            Self::Steady => 0,
            Self::Slower => at.read.saturating_sub(1),
        };
        let fast_reads = 1 + at.read - slow_reads;
        Counted { calls: (fast_reads + slow_reads) * runs, milliseconds: (fast_reads + slow_reads * 40) * runs }
    }

    fn row(self, in_trouble: bool, at: Moment) -> Rec {
        let counted = self.counted(in_trouble, at);
        let columns = Server::digest_columns().map(|column| (column.to_ascii_lowercase(), counted.value(&column)));
        let columns: Vec<_> = columns.collect();
        let counters: Vec<_> = columns.iter().map(|(column, value)| (column.as_str(), (*value).into())).collect();
        Rec::from_values(counters).with_fields(&[
            ("digest", self.id().into()),
            ("schema_name", "shop".into()),
            ("observed_at", at.text().into()),
            ("first_seen_us", Self::FIRST_SEEN.into()),
            ("took_us", 200u64.into()),
            ("sql_text", "SELECT `name` FROM `orders` WHERE `id` = ?".into()),
            ("source_text_bytes", 42u64.into()),
        ])
    }
}

impl Counted {
    fn value(&self, column: &str) -> u64 {
        match column {
            "COUNT_STAR" | "SUM_ROWS_SENT" | "SUM_ROWS_EXAMINED" => self.calls,
            "SUM_TIMER_WAIT" => self.milliseconds * 1_000_000_000,
            _ => 0,
        }
    }
}

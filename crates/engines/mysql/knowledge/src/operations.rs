//! Native metric meanings. Server totals and database measurements keep separate scopes.

use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{Counter, EngineOwners, MeasurementScope, UtcInstant};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{label, reads::Flavor};

pub const GLOBAL_STATUS: &str = "global-status";
pub const INNODB_METRICS: &str = "information_schema.innodb_metrics";
pub const TABLE_IO: &str = "performance_schema.table_io_waits_summary_by_table";
pub const WAITS: &str = "performance_schema.events_waits_summary_global_by_event_name";
pub const FILES: &str = "performance_schema.file_summary_by_instance";
pub const TRANSACTIONS: &str = "information_schema.innodb_trx";
pub const INNODB_HISTORY_LENGTH: &str = "trx_rseg_history_len";
const SETTINGS: [(&str, Option<&str>, Option<&str>); 23] = [
    ("performance_schema_digests_size", Some("10000"), Some("-1")),
    ("performance_schema_max_digest_length", Some("1024"), Some("1024")),
    ("performance_schema_max_sql_text_length", Some("1024"), Some("1024")),
    ("max_digest_length", Some("1024"), Some("1024")),
    ("innodb_buffer_pool_size", Some("134217728"), Some("134217728")),
    ("innodb_page_size", Some("16384"), Some("16384")),
    ("tmp_table_size", Some("16777216"), Some("16777216")),
    ("max_heap_table_size", Some("16777216"), Some("16777216")),
    // Which engine keeps internal temporary tables in memory, and TempTable's memory for all of them together (1 GB
    // on 8.0; 8.4 takes 3% of the host's memory, between 1 and 4 GB).
    ("internal_tmp_mem_storage_engine", Some("TempTable"), None),
    ("temptable_max_ram", Some(""), None),
    ("sort_buffer_size", Some("262144"), Some("2097152")),
    ("join_buffer_size", Some("262144"), Some("262144")),
    ("long_query_time", Some("10.000000"), Some("10.000000")),
    ("slow_query_log", Some("OFF"), Some("OFF")),
    ("log_output", Some("FILE"), Some("FILE")),
    ("performance_schema", Some("ON"), Some("OFF")),
    ("max_connections", Some("151"), Some("151")),
    ("innodb_flush_log_at_trx_commit", Some("1"), Some("1")),
    ("transaction_isolation", Some("REPEATABLE-READ"), Some("REPEATABLE-READ")),
    ("tx_isolation", None, Some("REPEATABLE-READ")),
    ("max_execution_time", Some("0"), None),
    ("max_statement_time", None, Some("0.000000")),
    ("userstat", None, Some("OFF")),
];

pub fn setting_names(flavor: Flavor) -> impl Iterator<Item = &'static str> {
    SETTINGS
        .iter()
        .filter(move |(_, mysql, maria)| match flavor {
            Flavor::Mysql => mysql.is_some(),
            Flavor::Mariadb => maria.is_some(),
        })
        .map(|(name, _, _)| *name)
}

fn show_global(kind: &str, names: impl Iterator<Item = &'static str>) -> String {
    let names = names.map(|name| format!("'{name}'")).collect::<Vec<_>>().join(", ");
    format!("/* culprit */ SHOW GLOBAL {kind} WHERE Variable_name IN ({names})")
}

pub fn settings_query(flavor: Flavor) -> String {
    show_global("VARIABLES", setting_names(flavor))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum CounterUnit {
    Seconds,
    Milliseconds,
    Picoseconds,
    Bytes,
    Count,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum CounterNature {
    Gauge,
    Cumulative,
}

pub struct Status {
    pub name: &'static str,
    pub unit: CounterUnit,
    pub nature: CounterNature,
    pub connection_outcome: bool,
}
macro_rules! status {
    ($name:literal, $unit:ident, $nature:ident) => {
        Status { name: $name, unit: CounterUnit::$unit, nature: CounterNature::$nature, connection_outcome: false }
    };
    ($name:literal, $unit:ident, $nature:ident, Connection) => {
        Status { connection_outcome: true, ..status!($name, $unit, $nature) }
    };
}
pub const STATUS: &[Status] = &[
    status!("Uptime", Seconds, Gauge),
    status!("Uptime_since_flush_status", Seconds, Gauge),
    status!("Connections", Count, Cumulative, Connection),
    status!("Aborted_connects", Count, Cumulative, Connection),
    status!("Aborted_clients", Count, Cumulative, Connection),
    status!("Connection_errors_accept", Count, Cumulative, Connection),
    status!("Connection_errors_internal", Count, Cumulative, Connection),
    status!("Connection_errors_max_connections", Count, Cumulative, Connection),
    status!("Connection_errors_peer_address", Count, Cumulative, Connection),
    status!("Connection_errors_select", Count, Cumulative, Connection),
    status!("Connection_errors_tcpwrap", Count, Cumulative, Connection),
    status!("Threads_created", Count, Cumulative, Connection),
    status!("Threads_running", Count, Gauge, Connection),
    status!("Threads_connected", Count, Gauge, Connection),
    status!("Max_used_connections", Count, Gauge),
    status!("Questions", Count, Cumulative),
    status!("Slow_queries", Count, Cumulative),
    status!("Bytes_received", Bytes, Cumulative),
    status!("Bytes_sent", Bytes, Cumulative),
    status!("Created_tmp_disk_tables", Count, Cumulative),
    status!("Created_tmp_tables", Count, Cumulative),
    status!("Innodb_buffer_pool_reads", Count, Cumulative),
    status!("Innodb_buffer_pool_read_requests", Count, Cumulative),
    status!("Innodb_buffer_pool_wait_free", Count, Cumulative),
    status!("Innodb_buffer_pool_bytes_data", Bytes, Gauge),
    status!("Innodb_buffer_pool_bytes_dirty", Bytes, Gauge),
    status!("Innodb_data_pending_reads", Count, Gauge),
    status!("Innodb_data_pending_writes", Count, Gauge),
    status!("Innodb_data_read", Bytes, Cumulative),
    status!("Innodb_data_written", Bytes, Cumulative),
    status!("Innodb_log_waits", Count, Cumulative),
    status!("Innodb_os_log_written", Bytes, Cumulative),
    status!("Innodb_row_lock_current_waits", Count, Gauge),
    status!("Innodb_row_lock_waits", Count, Cumulative),
    status!("Innodb_row_lock_time", Milliseconds, Cumulative),
    status!("Innodb_deadlocks", Count, Cumulative),
    status!("Innodb_history_list_length", Count, Gauge),
];
pub const WAITS_QUERY: &str =
    "SELECT w.EVENT_NAME AS event, w.COUNT_STAR AS tasks, w.SUM_TIMER_WAIT AS wait_ps, i.TIMED AS timed
    FROM performance_schema.events_waits_summary_global_by_event_name w
    LEFT JOIN performance_schema.setup_instruments i ON i.NAME=w.EVENT_NAME
    WHERE w.COUNT_STAR>0 AND w.EVENT_NAME NOT IN ('idle','wait/io/table/sql/handler')";
pub const FILES_QUERY: &str = "SELECT FILE_NAME AS file_name, EVENT_NAME AS event_name,
    COUNT_READ AS read_count, SUM_TIMER_READ AS read_ps, SUM_NUMBER_OF_BYTES_READ AS read_bytes,
    COUNT_WRITE AS write_count, SUM_TIMER_WRITE AS write_ps, SUM_NUMBER_OF_BYTES_WRITE AS write_bytes
    FROM performance_schema.file_summary_by_instance WHERE COUNT_READ+COUNT_WRITE>0";
pub fn innodb_query(flavor: Flavor, version: &str, limit: usize) -> String {
    let enabled = match flavor {
        Flavor::Mysql => "STATUS='enabled'",
        Flavor::Mariadb => "ENABLED=1",
    };
    let member = crate::reads::member_expression(flavor, version);
    format!(
        "/* culprit */ SELECT NAME AS name, COUNT AS value, TYPE AS native_type, CAST({enabled} AS CHAR) AS enabled,
            COUNT_RESET AS count_reset, DATE_FORMAT(TIME_ENABLED,'%Y-%m-%dT%H:%i:%sZ') AS enabled_at,
            DATE_FORMAT(TIME_RESET,'%Y-%m-%dT%H:%i:%sZ') AS reset_at,
            DATE_FORMAT(UTC_TIMESTAMP(6),'%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at, {member} AS member,
            CASE WHEN NAME='{INNODB_HISTORY_LENGTH}' THEN @@GLOBAL.innodb_max_purge_lag END AS purge_limit
         FROM information_schema.INNODB_METRICS WHERE NAME IN
            ('lock_deadlocks','lock_timeouts','trx_rseg_history_len','log_waits','buffer_pool_wait_free') LIMIT {limit}"
    )
}

pub fn replication_query(flavor: Flavor, version: &str) -> &'static str {
    let version = if flavor == Flavor::Mariadb { version.strip_prefix("5.5.5-").unwrap_or(version) } else { version };
    match flavor {
        Flavor::Mysql if culprit_model::version_at_least(version, [8, 0, 22]) => "SHOW REPLICA STATUS",
        Flavor::Mysql => "SHOW SLAVE STATUS",
        Flavor::Mariadb if culprit_model::version_at_least(version, [10, 5, 1]) => "SHOW ALL REPLICAS STATUS",
        Flavor::Mariadb => "SHOW ALL SLAVES STATUS",
    }
}

pub fn global_status_query() -> String {
    show_global("STATUS", STATUS.iter().map(|status| status.name))
}

pub const TABLE_IO_QUERY: &str = "/* culprit */ SELECT OBJECT_NAME AS name, COUNT_FETCH AS fetches,
    COUNT_INSERT AS inserts, COUNT_UPDATE AS updates, COUNT_DELETE AS deletes
    FROM performance_schema.table_io_waits_summary_by_table WHERE OBJECT_SCHEMA=? LIMIT ?";
pub const TRANSACTIONS_QUERY: &str =
    "/* culprit */ SELECT trx_id AS id, CAST(trx_mysql_thread_id AS CHAR) AS session_id,
    trx_state AS state, trx_isolation_level AS isolation_level,
    DATE_FORMAT(trx_started,'%Y-%m-%dT%H:%i:%s') AS started_without_offset,
    TIMESTAMPDIFF(MICROSECOND,trx_started,NOW(6)) DIV 1000 AS age_ms,
    trx_rows_locked AS rows_locked, trx_rows_modified AS rows_modified
    FROM information_schema.INNODB_TRX LIMIT ?";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct StatusRow {
    pub name: String,
    pub value: Counter,
}
impl StatusRow {
    pub fn spec(&self) -> Option<&'static Status> {
        STATUS.iter().find(|status| status.name.eq_ignore_ascii_case(&self.name))
    }
    pub fn scope(&self) -> MeasurementScope {
        MeasurementScope::Server
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct InnoDbMetricRow {
    pub name: String,
    pub enabled: bool,
    pub value: Option<Counter>,
    pub reset_value: Option<Counter>,
    pub enabled_at: Option<UtcInstant>,
    pub reset_at: Option<UtcInstant>,
    pub observed_at: UtcInstant,
    pub purge_limit: Option<Counter>,
}
impl InnoDbMetricRow {
    pub fn measurement(&self) -> Option<(Counter, CounterNature)> {
        let nature = match self.name.as_str() {
            INNODB_HISTORY_LENGTH => CounterNature::Gauge,
            "lock_deadlocks" | "lock_timeouts" | "log_waits" | "buffer_pool_wait_free" => CounterNature::Cumulative,
            _ => return None,
        };
        self.value.filter(|_| self.enabled).map(|value| (value, nature))
    }

    pub fn is_valid(&self) -> bool {
        matches!(
            self.name.as_str(),
            INNODB_HISTORY_LENGTH | "lock_deadlocks" | "lock_timeouts" | "log_waits" | "buffer_pool_wait_free"
        ) && (self.purge_limit.is_none() || self.name == INNODB_HISTORY_LENGTH)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct WaitRow {
    pub event: String,
    pub tasks: Counter,
    pub timed: Option<bool>,
    pub wait_ps: Option<Counter>,
}
impl WaitRow {
    /// A count is useful when instrumentation is untimed. A clock is useful only when timed was observed.
    pub fn measured_time(&self) -> Option<Counter> {
        self.wait_ps.filter(|_| self.timed == Some(true))
    }
    pub fn is_valid(&self) -> bool {
        label(&self.event) && self.tasks.get() > 0
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct FileIoRow {
    pub file: String,
    pub event: String,
    pub read_count: Counter,
    pub write_count: Counter,
    pub read_ps: Option<Counter>,
    pub write_ps: Option<Counter>,
    pub read_bytes: Option<Counter>,
    pub write_bytes: Option<Counter>,
}
impl FileIoRow {
    pub fn into_shared(mut self, mask_name: impl Fn(&str) -> String) -> Self {
        self.file = mask_name(&self.file);
        self
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct TableIoRow {
    pub table: String,
    pub fetches: Option<Counter>,
    pub inserts: Option<Counter>,
    pub updates: Option<Counter>,
    pub deletes: Option<Counter>,
}
impl TableIoRow {
    pub fn into_shared(mut self, mask_name: impl Fn(&str) -> String) -> Self {
        self.table = mask_name(&self.table);
        self
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct TransactionRow {
    pub id: String,
    pub session_id: Option<Counter>,
    pub state: String,
    pub isolation_level: Option<String>,
    pub age_ms: Option<Counter>,
    pub rows_locked: Option<Counter>,
    pub rows_modified: Option<Counter>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SettingRow {
    pub name: String,
    pub value: Option<String>,
}

impl SettingRow {
    pub fn valid_for(&self, flavor: Flavor) -> bool {
        setting_names(flavor).any(|name| name.eq_ignore_ascii_case(&self.name))
    }

    /// The compiled reference value is not a native default verdict. Empty means the compiled value is unknown.
    pub fn compiled_default(&self, flavor: Flavor) -> Option<&'static str> {
        SETTINGS
            .iter()
            .find(|(name, _, _)| name.eq_ignore_ascii_case(&self.name))
            .and_then(|(_, mysql, maria)| match flavor {
                Flavor::Mysql => *mysql,
                Flavor::Mariadb => *maria,
            })
            .filter(|value| !value.is_empty())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ReplicationRow {
    pub channel: String,
    pub receiver_running: Option<bool>,
    pub applier_running: Option<bool>,
    pub delay_seconds: Option<Counter>,
    pub receiver_error: Option<Counter>,
    pub applier_error: Option<Counter>,
}
impl ReplicationRow {
    pub fn into_shared(mut self, mask_name: impl Fn(&str) -> String) -> Self {
        if !self.channel.is_empty() {
            self.channel = mask_name(&self.channel);
        }
        self
    }
}

impl ReplicationRow {
    pub fn is_valid(&self) -> bool {
        self.channel.is_empty() || label(&self.channel)
    }

    /// Retain the native reading even when applier status cannot establish a live lag measurement.
    pub fn live_delay(&self) -> Option<Counter> {
        self.delay_seconds.filter(|_| self.applier_running == Some(true))
    }
}

const MEMBERS: &str = "replication_group_members";
const STATISTICS: &str = "replication_group_member_stats";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupLayout {
    columns: BTreeMap<String, BTreeSet<String>>,
}
impl GroupLayout {
    pub fn from_columns<'a>(rows: impl IntoIterator<Item = (&'a str, &'a str)>) -> culprit_model::Result<Self> {
        let mut columns = BTreeMap::<String, BTreeSet<String>>::new();
        for (table, name) in rows {
            if !matches!(table, MEMBERS | STATISTICS)
                || !label(name)
                || !columns.entry(table.into()).or_default().insert(name.to_ascii_uppercase())
                || columns.values().map(BTreeSet::len).sum::<usize>() > 64
            {
                return Err(crate::invalid());
            }
        }
        Ok(Self { columns })
    }
    fn has(&self, table: &str, column: &str) -> bool {
        self.columns.get(table).is_some_and(|set| set.contains(column))
    }
    pub fn members(&self) -> bool {
        ["CHANNEL_NAME", "MEMBER_ID", "MEMBER_STATE"].into_iter().all(|field| self.has(MEMBERS, field))
    }
    pub fn statistics(&self) -> bool {
        [
            "CHANNEL_NAME",
            "MEMBER_ID",
            "VIEW_ID",
            "COUNT_TRANSACTIONS_IN_QUEUE",
            "COUNT_TRANSACTIONS_CHECKED",
            "COUNT_CONFLICTS_DETECTED",
            "COUNT_TRANSACTIONS_ROWS_VALIDATING",
        ]
        .into_iter()
        .all(|field| self.has(STATISTICS, field))
    }
    fn optional(&self, table: &str, column: &str, alias: &str) -> String {
        format!("{} AS {alias}", if self.has(table, column) { column } else { "NULL" })
    }
    pub fn query(&self, kind: GroupKind) -> String {
        let mut fields = vec![
            "CHANNEL_NAME AS channel".into(),
            "MEMBER_ID AS member_id".into(),
            "@@GLOBAL.server_uuid AS observer_id".into(),
            "@@GLOBAL.group_replication_group_name AS group_id".into(),
            "DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at".into(),
        ];
        let table = match kind {
            GroupKind::Members => {
                fields.push("MEMBER_STATE AS member_state".into());
                fields.push(self.optional(MEMBERS, "MEMBER_ROLE", "member_role"));
                fields.push(self.optional(MEMBERS, "MEMBER_VERSION", "member_version"));
                MEMBERS
            }
            GroupKind::Statistics => {
                fields.push("VIEW_ID AS view_id".into());
                fields.extend(GroupCounter::ALL.map(|field| self.optional(STATISTICS, field.native(), field.alias())));
                STATISTICS
            }
        };
        format!("/* culprit */ SELECT {} FROM performance_schema.{table} LIMIT ?", fields.join(", "))
    }
}

#[derive(Clone, Copy)]
pub enum GroupKind {
    Members,
    Statistics,
}
#[derive(Clone, Copy)]
enum GroupCounter {
    CertificationQueue,
    Checked,
    Conflicts,
    RowsValidating,
    ApplierQueue,
    RemoteApplied,
    LocalProposed,
    LocalRollback,
}
impl GroupCounter {
    const ALL: [Self; 8] = [
        Self::CertificationQueue,
        Self::Checked,
        Self::Conflicts,
        Self::RowsValidating,
        Self::ApplierQueue,
        Self::RemoteApplied,
        Self::LocalProposed,
        Self::LocalRollback,
    ];
    fn native(self) -> &'static str {
        match self {
            Self::CertificationQueue => "COUNT_TRANSACTIONS_IN_QUEUE",
            Self::Checked => "COUNT_TRANSACTIONS_CHECKED",
            Self::Conflicts => "COUNT_CONFLICTS_DETECTED",
            Self::RowsValidating => "COUNT_TRANSACTIONS_ROWS_VALIDATING",
            Self::ApplierQueue => "COUNT_TRANSACTIONS_REMOTE_IN_APPLIER_QUEUE",
            Self::RemoteApplied => "COUNT_TRANSACTIONS_REMOTE_APPLIED",
            Self::LocalProposed => "COUNT_TRANSACTIONS_LOCAL_PROPOSED",
            Self::LocalRollback => "COUNT_TRANSACTIONS_LOCAL_ROLLBACK",
        }
    }
    fn alias(self) -> &'static str {
        match self {
            Self::CertificationQueue => "certification_queue",
            Self::Checked => "checked",
            Self::Conflicts => "conflicts",
            Self::RowsValidating => "rows_validating",
            Self::ApplierQueue => "applier_queue",
            Self::RemoteApplied => "remote_applied",
            Self::LocalProposed => "local_proposed",
            Self::LocalRollback => "local_rollback",
        }
    }
}
pub const GROUP_MEMBERS_SOURCE: &str = "group-replication-members";
pub const GROUP_STATISTICS_SOURCE: &str = "group-replication-statistics";
pub const GROUP_LAYOUT: &str = "/* culprit */ SELECT TABLE_NAME AS table_name, COLUMN_NAME AS column_name
    FROM information_schema.COLUMNS WHERE TABLE_SCHEMA='performance_schema'
    AND TABLE_NAME IN ('replication_group_members','replication_group_member_stats') LIMIT 65";
const GALERA_STATUS_FIELDS: &[&str] = &[
    "wsrep_ready",
    "wsrep_connected",
    "wsrep_cluster_status",
    "wsrep_local_state_comment",
    "wsrep_flow_control_paused",
];
pub fn galera_status_query() -> String {
    show_global("STATUS", GALERA_STATUS_FIELDS.iter().copied())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum GroupRow {
    Member {
        group: String,
        observer: String,
        member: String,
        channel: String,
        state: String,
        role: Option<String>,
        version: Option<String>,
    },
    Statistics {
        group: String,
        observer: String,
        member: String,
        channel: String,
        view_id: Option<String>,
        certification_queue: Option<Counter>,
        checked: Option<Counter>,
        conflicts: Option<Counter>,
        rows_validating: Option<Counter>,
        applier_queue: Option<Counter>,
        remote_applied: Option<Counter>,
        local_proposed: Option<Counter>,
        local_rollback: Option<Counter>,
    },
}
impl GroupRow {
    pub fn into_shared(mut self, mask_name: impl Fn(&str) -> String) -> Self {
        match &mut self {
            Self::Member { group, observer, member, channel, .. }
            | Self::Statistics { group, observer, member, channel, .. } => {
                for value in [group, observer, member, channel] {
                    *value = mask_name(value);
                }
            }
        }
        if let Self::Statistics { view_id: Some(view), .. } = &mut self {
            *view = mask_name(view);
        }
        self
    }
}

impl GroupRow {
    pub fn valid_for(&self, declared_group: &str, declared_observer: &str) -> bool {
        let (group, observer, member, channel) = match self {
            Self::Member { group, observer, member, channel, .. }
            | Self::Statistics { group, observer, member, channel, .. } => (group, observer, member, channel),
        };
        group == declared_group
            && observer == declared_observer
            && label(group)
            && label(observer)
            && label(member)
            && label(channel)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct GaleraRow {
    pub ready: Option<bool>,
    pub connected: Option<bool>,
    pub primary_component: Option<bool>,
    pub local_state: Option<String>,
    pub flow_control_paused: Option<f64>,
}
impl GaleraRow {
    pub fn is_valid(&self) -> bool {
        self.local_state.as_deref().is_none_or(label)
            && self.flow_control_paused.is_none_or(|ratio| ratio.is_finite() && (0.0..=1.0).contains(&ratio))
    }
}

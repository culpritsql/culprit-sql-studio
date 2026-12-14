//! Native metric meanings. Server totals and database measurements keep separate scopes.

use culprit_protocol::reports::commit_pipeline::CommitPipelineCounterKind;
use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{
    Counter, EngineOwners, MeasurementScope, Result, UtcInstant,
    measurement::CounterUnit as MeasurementUnit,
    native_counters::{CounterNature as MeasurementNature, NativeCounterSet},
    resources::{
        ConnectionOutcomeAvailability, ConnectionOutcomeMetricKind, ConnectionOutcomeMetricSpec,
        ConnectionOutcomeProfile,
    },
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{invalid, label, reads::Flavor};

pub const GLOBAL_STATUS: &str = "global-status";
pub const REFUSALS: &str = "Connection_errors_max_connections";
pub const FLUSH_AGE: &str = "Uptime_since_flush_status";
pub const INNODB_METRICS: &str = "information_schema.innodb_metrics";
pub const TABLE_IO: &str = "performance_schema.table_io_waits_summary_by_table";
pub const WAITS: &str = "performance_schema.events_waits_summary_global_by_event_name";
pub const FILES: &str = "performance_schema.file_summary_by_instance";
pub const TRANSACTIONS: &str = "information_schema.innodb_trx";
/// The native object accompanying the purge limit in an InnoDB metric row.
pub(crate) const PURGE_LIMIT_OBJECT: &str = "global_variables";
pub const INNODB_PURGE_LIMIT: &str = "innodb_max_purge_lag";
pub const INNODB_HISTORY_LENGTH: &str = "trx_rseg_history_len";
#[derive(Clone, Copy)]
enum ProductDefault {
    Absent,
    Variable,
    Fixed(&'static str),
}

use ProductDefault::{Absent, Fixed, Variable};

/// Units and reference defaults of one setting on the selected server product.
#[derive(Clone, Copy)]
pub struct GlobalVariable {
    pub name: &'static str,
    pub unit: Option<&'static str>,
    pub compiled_default: Option<&'static str>,
}

const SETTINGS: &[(&str, Option<&str>, ProductDefault, ProductDefault)] = &[
    ("performance_schema_digests_size", None, Fixed("10000"), Fixed("-1")),
    ("performance_schema_max_digest_length", Some("B"), Fixed("1024"), Fixed("1024")),
    ("performance_schema_max_sql_text_length", Some("B"), Fixed("1024"), Fixed("1024")),
    ("max_digest_length", Some("B"), Fixed("1024"), Fixed("1024")),
    ("innodb_buffer_pool_size", Some("B"), Fixed("134217728"), Fixed("134217728")),
    ("innodb_page_size", Some("B"), Fixed("16384"), Fixed("16384")),
    ("tmp_table_size", Some("B"), Fixed("16777216"), Fixed("16777216")),
    ("max_heap_table_size", Some("B"), Fixed("16777216"), Fixed("16777216")),
    ("internal_tmp_mem_storage_engine", None, Fixed("TempTable"), Absent),
    ("temptable_max_ram", Some("B"), Variable, Absent),
    ("sort_buffer_size", Some("B"), Fixed("262144"), Fixed("2097152")),
    ("join_buffer_size", Some("B"), Fixed("262144"), Fixed("262144")),
    ("long_query_time", Some("s"), Fixed("10.000000"), Fixed("10.000000")),
    ("slow_query_log", None, Fixed("OFF"), Fixed("OFF")),
    ("log_output", None, Fixed("FILE"), Fixed("FILE")),
    ("performance_schema", None, Fixed("ON"), Fixed("OFF")),
    ("max_connections", None, Fixed("151"), Fixed("151")),
    ("innodb_flush_log_at_trx_commit", None, Fixed("1"), Fixed("1")),
    ("transaction_isolation", None, Fixed("REPEATABLE-READ"), Fixed("REPEATABLE-READ")),
    ("tx_isolation", None, Absent, Fixed("REPEATABLE-READ")),
    ("max_execution_time", Some("ms"), Fixed("0"), Absent),
    ("max_statement_time", Some("s"), Absent, Fixed("0.000000")),
    ("userstat", None, Absent, Fixed("OFF")),
];

pub fn global_variables(flavor: Flavor) -> impl Iterator<Item = GlobalVariable> {
    SETTINGS.iter().filter_map(move |&(name, unit, mysql, mariadb)| {
        let reference = match flavor {
            Flavor::Mysql => mysql,
            Flavor::Mariadb => mariadb,
        };
        let compiled_default = match reference {
            Absent => return None,
            Variable => None,
            Fixed(value) => Some(value),
        };
        Some(GlobalVariable { name, unit, compiled_default })
    })
}

pub(crate) fn all_setting_names() -> impl Iterator<Item = &'static str> {
    SETTINGS.iter().map(|&(name, ..)| name)
}

pub fn setting_names(flavor: Flavor) -> impl Iterator<Item = &'static str> {
    global_variables(flavor).map(|field| field.name)
}

fn show_global(kind: &str, names: impl Iterator<Item = &'static str>) -> String {
    let names = names
        .map(|name| culprit_mysql_portable::quote_string_literal(name).expect("static MySQL variable literal"))
        .collect::<Vec<_>>()
        .join(", ");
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
    pub connection_outcome: Option<ConnectionOutcomeMetricKind>,
}
macro_rules! status {
    ($name:expr, $unit:ident, $nature:ident) => {
        Status { name: $name, unit: CounterUnit::$unit, nature: CounterNature::$nature, connection_outcome: None }
    };
    ($name:expr, $unit:ident, $nature:ident, $kind:ident) => {
        Status { connection_outcome: Some(ConnectionOutcomeMetricKind::$kind), ..status!($name, $unit, $nature) }
    };
}
pub const STATUS: &[Status] = &[
    status!("Uptime", Seconds, Gauge),
    status!(FLUSH_AGE, Seconds, Gauge),
    status!("Connections", Count, Cumulative, ConnectionAttempts),
    status!("Aborted_connects", Count, Cumulative, FailedConnectionAttempts),
    status!("Aborted_clients", Count, Cumulative, AbortedClientConnections),
    status!("Connection_errors_accept", Count, Cumulative, ConnectionErrorsAccept),
    status!("Connection_errors_internal", Count, Cumulative, ConnectionErrorsInternal),
    status!(REFUSALS, Count, Cumulative, ConnectionErrorsMaxConnections),
    status!("Connection_errors_peer_address", Count, Cumulative, ConnectionErrorsPeerAddress),
    status!("Connection_errors_select", Count, Cumulative, ConnectionErrorsSelect),
    status!("Connection_errors_tcpwrap", Count, Cumulative, ConnectionErrorsTcpwrap),
    status!("Threads_created", Count, Cumulative, ThreadsCreated),
    status!("Threads_running", Count, Gauge, ThreadsRunning),
    status!("Threads_connected", Count, Gauge, ThreadsConnected),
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
impl Status {
    pub(crate) fn records_member(&self) -> bool {
        matches!(self.name, REFUSALS | FLUSH_AGE)
    }

    pub(crate) fn measurement(&self) -> (MeasurementUnit, MeasurementNature) {
        let unit = match self.unit {
            CounterUnit::Seconds => MeasurementUnit::Seconds,
            CounterUnit::Milliseconds => MeasurementUnit::Milliseconds,
            CounterUnit::Picoseconds => MeasurementUnit::Picoseconds,
            CounterUnit::Bytes => MeasurementUnit::Bytes,
            CounterUnit::Count => MeasurementUnit::Count,
        };
        let nature = match self.nature {
            CounterNature::Gauge => MeasurementNature::Gauge,
            CounterNature::Cumulative => MeasurementNature::Cumulative,
        };
        (unit, nature)
    }
}

/// A history endpoint must be part of a complete read of the declared native source.
pub(crate) fn complete_counter_source(sources: &[culprit_model::StateSourceCoverage], source: &str) -> bool {
    sources.iter().any(|coverage| {
        coverage.source == source
            && coverage.state == culprit_model::SourceState::Collected
            && coverage.complete_scope
            && coverage.error_code.is_none()
            && coverage.stopped.is_none()
    })
}

pub(crate) fn status_spec(name: &str) -> Option<&'static Status> {
    STATUS.iter().find(|spec| spec.name.eq_ignore_ascii_case(name))
}

/// The global status read has no native observation clock. Keep it independent of other captures.
pub fn connection_outcome_profile(source: &str, counters: &NativeCounterSet) -> Option<ConnectionOutcomeProfile> {
    if source != GLOBAL_STATUS {
        return None;
    }
    let status = status_spec(&counters.identity.id)?;
    let kind = status.connection_outcome?;
    Some(ConnectionOutcomeProfile {
        scope: MeasurementScope::Server,
        metrics: vec![ConnectionOutcomeMetricSpec {
            native_key: status.name,
            kind,
            availability: ConnectionOutcomeAvailability::Supported,
        }],
        properties: Default::default(),
    })
}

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
            CASE WHEN NAME='{INNODB_HISTORY_LENGTH}' THEN @@GLOBAL.{INNODB_PURGE_LIMIT} END AS purge_limit
         FROM information_schema.INNODB_METRICS WHERE NAME IN
            ('lock_deadlocks','lock_timeouts','trx_rseg_history_len','log_waits','buffer_pool_wait_free') LIMIT {limit}"
    )
}

pub(crate) struct ReplicationStatusQuery {
    pub(crate) preferred: &'static str,
    alternate: &'static str,
}

impl ReplicationStatusQuery {
    pub(crate) fn for_server(flavor: Flavor, version: &str) -> Self {
        let (renamed, current, previous) = match flavor {
            Flavor::Mysql => {
                (culprit_model::version_at_least(version, [8, 0, 22]), "SHOW REPLICA STATUS", "SHOW SLAVE STATUS")
            }
            Flavor::Mariadb => {
                let version = version.strip_prefix("5.5.5-").unwrap_or(version);
                (
                    culprit_model::version_at_least(version, [10, 5, 1]),
                    "SHOW ALL REPLICAS STATUS",
                    "SHOW ALL SLAVES STATUS",
                )
            }
        };
        if renamed {
            Self { preferred: current, alternate: previous }
        } else {
            Self { preferred: previous, alternate: current }
        }
    }

    /// The version can describe a compatible product. Only a native parser rejection of our fixed
    /// status command warrants trying the other spelling.
    pub(crate) fn alternate_for(&self, error: &culprit_model::Error) -> Option<&'static str> {
        use culprit_model::error::{DatabaseCode, DatabaseFailure, ErrorCode, FailureClass};

        const ER_PARSE_ERROR: u32 = 1064;
        let syntax =
            FailureClass::Database { kind: DatabaseFailure::Syntax, code: Some(DatabaseCode::Number(ER_PARSE_ERROR)) };
        (error.code == ErrorCode::QueryFailed && error.detail.is_none() && error.diagnostic()?.class == Some(syntax))
            .then_some(self.alternate)
    }
}

pub fn replication_query(flavor: Flavor, version: &str) -> &'static str {
    ReplicationStatusQuery::for_server(flavor, version).preferred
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

/// Decode the native spelling and optional counter independently of host publication.
pub fn decode_status(row: &impl crate::reads::NativeEvidenceRow) -> Result<(String, &'static Status, Option<Counter>)> {
    let name = row.native_text("variable_name")?.filter(|value| !value.is_empty()).ok_or_else(invalid)?;
    let spec = status_spec(&name).ok_or_else(invalid)?;
    Ok((name, spec, row.unsigned("value")?.map(Counter::new)))
}

/// Bind a bounded SHOW variable to its declared server measurement. Only a qualified acquisition
/// may supply the process-independent member marker used by the admission history.
pub fn status_counter_set(
    row: &impl crate::reads::NativeEvidenceRow,
    member: Option<&culprit_model::SharedResourceIdentity>,
) -> Result<culprit_model::native_counters::NativeCounterSet> {
    use culprit_model::{NativeIdentity, native_counters::NativeCounterSample};

    let (name, spec, value) = decode_status(row)?;
    let scope = MeasurementScope::Server;
    let (unit, nature) = spec.measurement();
    let counters = value
        .into_iter()
        .map(|value| NativeCounterSample {
            nature,
            ..NativeCounterSample::gauge(spec.name, value.get(), unit, scope, GLOBAL_STATUS, spec.name)
        })
        .collect();
    let mut properties = BTreeMap::new();
    if let Some(member) = member.filter(|_| spec.records_member()) {
        properties.insert("counter_member".into(), member.telemetry_id()?);
    }
    let set = NativeCounterSet {
        identity: NativeIdentity::new(name),
        scope,
        counters,
        properties,
        ratios: vec![],
        ratio_gaps: vec![],
    };
    set.is_valid().then_some(set).ok_or_else(invalid)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct StatusRow {
    pub name: String,
    pub value: Counter,
}
impl StatusRow {
    pub fn spec(&self) -> Option<&'static Status> {
        status_spec(&self.name)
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

    pub fn compiled_default(&self, flavor: Flavor) -> Option<&'static str> {
        global_variables(flavor).find(|field| field.name.eq_ignore_ascii_case(&self.name))?.compiled_default
    }
}

pub use crate::replication::ReplicationRow;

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
impl GroupKind {
    pub const ALL: [Self; 2] = [Self::Members, Self::Statistics];
    pub fn source(self) -> &'static str {
        match self {
            Self::Members => GROUP_MEMBERS_SOURCE,
            Self::Statistics => GROUP_STATISTICS_SOURCE,
        }
    }
}

#[derive(Clone, Copy)]
pub enum GroupCounter {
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
    pub const ALL: [Self; 8] = [
        Self::CertificationQueue,
        Self::Checked,
        Self::Conflicts,
        Self::RowsValidating,
        Self::ApplierQueue,
        Self::RemoteApplied,
        Self::LocalProposed,
        Self::LocalRollback,
    ];
    pub fn native(self) -> &'static str {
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
    pub fn alias(self) -> &'static str {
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
pub use crate::galera::galera_status_query;

/// Each range option belongs to the parent table and records its native partition name after the bound.
pub const PARTITION_BOUNDS: culprit_check_kit::partition_tail::PartitionBounds =
    culprit_check_kit::partition_tail::PartitionBounds::ParentOptions(named_upper_literal);

fn named_upper_literal(bound: &str) -> Option<(&str, &str)> {
    const PREFIX: &str = "VALUES LESS THAN";
    let bound = bound.trim();
    if !bound.get(..PREFIX.len())?.eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    let (value, name) = bound[PREFIX.len()..].trim_start().strip_prefix('(')?.split_once("):")?;
    let literal = value.trim().strip_prefix('\'')?.strip_suffix('\'')?.trim();
    (!name.trim().is_empty() && !literal.is_empty() && !literal.contains('\'')).then_some((name, literal))
}

/// Server-wide redo counters without an inferred transaction, database or worker owner.
pub fn redo_counter(
    source: &str,
    counter: &culprit_model::native_counters::NativeCounterSample,
) -> Option<CommitPipelineCounterKind> {
    use culprit_model::{measurement::CounterUnit, native_counters::CounterNature};
    if counter.native_object != source
        || counter.native_name != counter.key
        || counter.nature != CounterNature::Cumulative
    {
        return None;
    }
    match (source, counter.key.as_str(), counter.unit) {
        ("global-status", "Innodb_os_log_written", CounterUnit::Bytes) => Some(CommitPipelineCounterKind::WrittenBytes),
        ("global-status", "Innodb_log_waits", CounterUnit::Count)
        | ("information_schema.innodb_metrics", "log_waits", CounterUnit::Count) => {
            Some(CommitPipelineCounterKind::LogBufferWaits)
        }
        _ => None,
    }
}

/// Aggregate label for combined InnoDB redo log files.
pub fn merged_redo_log_label(name: &str) -> Option<&'static str> {
    (name.contains("ib_redo") || name.contains("ib_logfile")).then_some("redo log")
}

#[cfg(test)]
mod redo_tests {
    use super::{CommitPipelineCounterKind, merged_redo_log_label, redo_counter};
    use culprit_model::{
        FileKind, MeasurementScope,
        measurement::CounterUnit,
        native_counters::{CounterNature, NativeCounterSample},
        resources::{FileIo, FileIoContext, merged_from},
        signals::merge_logs_with,
    };

    #[test]
    fn redo_files_add_up_to_one_log() {
        let file = |name: &str, kind: FileKind, writes: f64, write_ms: f64| FileIo {
            context: FileIoContext::STORAGE,
            name: name.into(),
            name_token: None,
            kind,
            database: None,
            reads: 0.0,
            read_ms: None,
            read_bytes: None,
            writes,
            write_ms: Some(write_ms),
            write_bytes: None,
            scope: None,
            stats_reset: None,
            queued_read_ms: None,
            queued_write_ms: None,
            logical_size: None,
            maximum_size: None,
            write_operation: None,
        };
        let files = vec![
            file("#ib_redo10", FileKind::Log, 600.0, 3.0),
            file("#ib_redo11", FileKind::Log, 900.0, 6.0),
            file("shop/orders.ibd", FileKind::Data, 10.0, 1.0),
        ];
        let merged = merge_logs_with(&files, merged_redo_log_label);
        let log = merged.iter().find(|f| f.kind == FileKind::Log).unwrap();
        assert_eq!((log.name.as_str(), log.writes, log.write_ms), ("redo log", 1_500.0, Some(9.0)));
        assert_eq!(merged.len(), 2);
        // What it was made of, by the names the snapshot gives them.
        assert_eq!(merged_from(log, &files), [files[0].reference(), files[1].reference()]);
        let data = merged.iter().find(|f| f.kind == FileKind::Data).unwrap();
        assert_eq!(merged_from(data, &files), [data.reference()]);
    }

    #[test]
    fn redo_totals_require_the_native_source_counter_name_unit_and_nature() {
        let source = "global-status";
        let names = [("Innodb_os_log_written", CounterUnit::Bytes), ("Innodb_log_waits", CounterUnit::Count)];
        for (name, unit) in names {
            let mut point = NativeCounterSample::gauge(name, 0, unit, MeasurementScope::Server, source, name);
            assert!(redo_counter(source, &point).is_none());
            point.nature = CounterNature::Cumulative;
            match name {
                "Innodb_os_log_written" => {
                    assert!(matches!(redo_counter(source, &point), Some(CommitPipelineCounterKind::WrittenBytes)))
                }
                _ => assert!(matches!(redo_counter(source, &point), Some(CommitPipelineCounterKind::LogBufferWaits))),
            }
            assert!(redo_counter("session-status", &point).is_none());
            point.native_name = "unrelated".into();
            assert!(redo_counter(source, &point).is_none());
            point.native_name = name.into();
            point.unit = CounterUnit::Milliseconds;
            assert!(redo_counter(source, &point).is_none());
        }
    }
}

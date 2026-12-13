//! Native request, wait and guarded SQL payloads.

/// A census participant with its original session context and optional native blocking-session point.
pub type MssqlActivityPoint = culprit_protocol::activity::ActivityPoint<
    Option<Box<culprit_protocol::activity::ActivitySessionContext<session_context::MssqlSessionContext>>>,
    locks::MssqlActivityLock,
>;

pub const FRAME_CLOCK: &str = concat!(
    include_str!("database_identity/catalog_binding.sql"),
    "\nDECLARE /* culprit */ @at datetime2=SYSUTCDATETIME(), @native_now datetime2=SYSDATETIME();\n"
);

pub mod blocking;
pub mod live;
pub mod locks;
pub mod profile;
pub mod reads;
pub mod session_context;
pub mod waits;

#[derive(Clone, Copy)]
pub enum QueryPolicy {
    Activity,
    /// This diagnostic must not request execution workspace memory while investigating grant pressure.
    MemoryDiagnostic,
    /// Bounded opt-in metadata lookup avoids the diagnostic itself requesting hash/sort workspace memory.
    SerialMetadata,
}
impl QueryPolicy {
    pub fn hints(self) -> &'static str {
        match self {
            Self::Activity => "OPTION(MAXDOP 1)",
            Self::MemoryDiagnostic | Self::SerialMetadata => "OPTION(MAXDOP 1, LOOP JOIN)",
        }
    }
}

pub const REQUEST_COLUMNS: &str = r#"s.session_id,CONVERT(varchar(40),CAST(s.login_time AS datetime2),126) AS session_generation,
  r.request_id,CONVERT(varchar(40),CAST(r.start_time AS datetime2),126) AS request_generation,
  DB_NAME(COALESCE(r.database_id,s.database_id)) AS session_database,r.command,COALESCE(r.status,s.status) AS state,
  s.program_name,s.login_name,s.host_name,s.open_transaction_count,
  r.total_elapsed_time AS elapsed_ms,
  CONVERT(varchar(40),CAST(s.last_request_start_time AS datetime2),126) AS last_request_start,
  CONVERT(varchar(40),CAST(s.last_request_end_time AS datetime2),126) AS last_request_end,
  s.cpu_time AS session_cpu_ms,s.logical_reads AS session_logical_reads,s.reads AS session_physical_reads,s.writes AS session_writes,
  r.cpu_time AS request_cpu_ms,r.logical_reads AS request_logical_reads,r.reads AS request_physical_reads,r.writes AS request_writes,
  r.wait_type,r.wait_resource,CASE WHEN r.wait_type IS NOT NULL THEN r.wait_time END AS wait_ms,r.blocking_session_id,
  CASE WHEN r.blocking_session_id>0 THEN CONVERT(varchar(40),CAST(b.login_time AS datetime2),126) END AS blocker_generation,
  CONVERT(varchar(16),r.query_hash,2) AS query_hash,CONVERT(varchar(128),r.sql_handle,2) AS sql_handle,
  r.statement_start_offset AS statement_start,r.statement_end_offset AS statement_end,r.database_id AS request_database_id"#;

// XML selectors work on databases whose compatibility level predates OPENJSON. Values are typed and validated.
const CURRENT_SQL_BODY: &str = r#"
DECLARE /* culprit */ @ids xml=CONVERT(xml,@P1);
SELECT /* culprit */ i.session_id,i.session_generation,i.request_id,i.request_generation,
 CASE WHEN r.request_id IS NOT NULL AND r.sql_handle=CONVERT(varbinary(64),i.sql_handle,2)
  AND r.statement_start_offset=i.statement_start AND r.statement_end_offset=i.statement_end THEN 1 ELSE 0 END AS matched,
 t.encrypted,fragment.source_bytes,
 CASE WHEN fragment.source_bytes<=@P2 THEN SUBSTRING(t.text COLLATE Latin1_General_100_BIN2,r.statement_start_offset/2+1,fragment.source_bytes/2) END AS payload
FROM @ids.nodes('/activity/row') n(x)
CROSS APPLY(SELECT x.value('@session[1]','int') AS session_id,x.value('@login[1]','varchar(40)') AS session_generation,
 x.value('@request[1]','int') AS request_id,x.value('@started[1]','varchar(40)') AS request_generation,
 x.value('@handle[1]','varchar(128)') AS sql_handle,x.value('@begin[1]','int') AS statement_start,
 x.value('@end[1]','int') AS statement_end,x.value('@database[1]','int') AS database_id) i
LEFT JOIN sys.dm_exec_sessions s ON s.session_id=i.session_id AND s.login_time=CAST(CONVERT(datetime2,i.session_generation,126) AS datetime)
LEFT JOIN sys.dm_exec_requests r ON r.session_id=s.session_id AND r.request_id=i.request_id
 AND r.start_time=CAST(CONVERT(datetime2,i.request_generation,126) AS datetime) AND r.database_id=i.database_id
OUTER APPLY sys.dm_exec_sql_text(CASE WHEN r.sql_handle=CONVERT(varbinary(64),i.sql_handle,2)
 AND r.statement_start_offset=i.statement_start AND r.statement_end_offset=i.statement_end THEN r.sql_handle END) t
OUTER APPLY(SELECT CASE WHEN r.statement_start_offset>=0 AND r.statement_start_offset<=DATALENGTH(t.text)
 AND(r.statement_end_offset=-1 OR r.statement_end_offset>=r.statement_start_offset) THEN
 CASE WHEN r.statement_end_offset=-1 OR CONVERT(bigint,r.statement_end_offset)+2>DATALENGTH(t.text) THEN DATALENGTH(t.text)-r.statement_start_offset
 ELSE CONVERT(bigint,r.statement_end_offset)-r.statement_start_offset+2 END END AS source_bytes) fragment
"#;

const PREVIOUS_BATCH_BODY: &str = r#"
DECLARE /* culprit */ @ids xml=CONVERT(xml,@P1);
SELECT /* culprit */ i.session_id,i.session_generation,
 CASE WHEN s.session_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM sys.dm_exec_requests r WHERE r.session_id=s.session_id) THEN 1 ELSE 0 END AS matched,
 t.encrypted,DATALENGTH(t.text) AS source_bytes,CASE WHEN DATALENGTH(t.text)<=@P2 THEN t.text END AS payload
FROM @ids.nodes('/activity/row') n(x)
CROSS APPLY(SELECT x.value('@session[1]','int') AS session_id,x.value('@login[1]','varchar(40)') AS session_generation,
 x.value('@last_start[1]','varchar(40)') AS last_request_start,x.value('@last_end[1]','varchar(40)') AS last_request_end) i
LEFT JOIN sys.dm_exec_sessions s ON s.session_id=i.session_id AND s.login_time=CAST(CONVERT(datetime2,i.session_generation,126) AS datetime)
 AND s.last_request_start_time=CAST(CONVERT(datetime2,i.last_request_start,126) AS datetime) AND s.last_request_end_time=CAST(CONVERT(datetime2,i.last_request_end,126) AS datetime)
LEFT JOIN sys.dm_exec_connections c ON c.session_id=s.session_id AND c.most_recent_session_id=s.session_id AND c.parent_connection_id IS NULL
OUTER APPLY sys.dm_exec_sql_text(CASE WHEN NOT EXISTS(SELECT 1 FROM sys.dm_exec_requests r WHERE r.session_id=s.session_id) THEN c.most_recent_sql_handle END) t
"#;

pub fn details(previous: bool, policy: QueryPolicy) -> String {
    let body = if previous { PREVIOUS_BATCH_BODY } else { CURRENT_SQL_BODY };
    format!("{body}{}", policy.hints())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WaitScope {
    Database,
    Server,
    ElasticPool,
}
impl WaitScope {
    pub fn for_scan(azure_sql_database: bool) -> Self {
        if azure_sql_database { Self::Database } else { Self::Server }
    }
    pub(crate) fn view_name(self) -> &'static str {
        match self {
            Self::Database => "sys.dm_db_wait_stats",
            Self::Server | Self::ElasticPool => "sys.dm_os_wait_stats",
        }
    }
}
pub fn waits_sql(scope: WaitScope) -> String {
    let pool = matches!(scope, WaitScope::ElasticPool);
    let view = scope.view_name();
    let top = if pool { "/* culprit */ TOP (@P1) " } else { "" };
    let order = if pool { "ORDER BY wait_type " } else { "" };
    format!(
        "SELECT {top}wait_type, waiting_tasks_count, wait_time_ms, signal_wait_time_ms, max_wait_time_ms FROM {view}
WHERE waiting_tasks_count > 0 OR wait_time_ms > 0 OR signal_wait_time_ms > 0 OR max_wait_time_ms > 0
{order}OPTION (MAXDOP 1)"
    )
}

#[derive(Clone, Debug)]
pub struct WaitSample {
    pub name: String,
    pub scope: culprit_model::MeasurementScope,
    pub waiting_tasks_count: culprit_model::Counter,
    pub wait_time_ms: culprit_model::Counter,
    pub signal_wait_time_ms: culprit_model::Counter,
    pub max_wait_time_ms: culprit_model::Counter,
}

impl From<WaitSample> for culprit_protocol::wait_semantics::WaitCounterObservation {
    fn from(sample: WaitSample) -> Self {
        Self {
            mechanism: sample.mechanism(),
            source: sample.source_id().into(),
            reset: sample.reset_marker(),
            wait_type: sample.name,
            scope: sample.scope,
            waiting_tasks_count: sample.waiting_tasks_count.get().to_string(),
            wait_time_ms: sample.wait_time_ms.get().to_string(),
            signal_wait_time_ms: sample.signal_wait_time_ms.get().to_string(),
            max_wait_time_ms: sample.max_wait_time_ms.get().to_string(),
        }
    }
}

impl WaitSample {
    pub fn decode(row: &crate::row::NativeRow, scope: WaitScope) -> culprit_model::Result<Self> {
        use crate::row::{integer, invalid_data, text};
        use culprit_model::MeasurementScope;
        let name = text(row, "wait_type")?;
        if !culprit_model::ids::valid_evidence_key(&name) {
            return Err(invalid_data());
        }
        let count = |column| integer(row, column).map(|value| culprit_model::Counter::new(value as u64));
        Ok(Self {
            name,
            scope: match scope {
                WaitScope::Database => MeasurementScope::Database,
                WaitScope::Server => MeasurementScope::Server,
                WaitScope::ElasticPool => MeasurementScope::Pool,
            },
            waiting_tasks_count: count("waiting_tasks_count")?,
            wait_time_ms: count("wait_time_ms")?,
            signal_wait_time_ms: count("signal_wait_time_ms")?,
            max_wait_time_ms: count("max_wait_time_ms")?,
        })
    }

    pub fn counts(&self) -> culprit_protocol::wait_semantics::counters::WaitCounterValues {
        culprit_protocol::wait_semantics::counters::WaitCounterValues {
            waiting_tasks: self.waiting_tasks_count.get(),
            wait_ms: self.wait_time_ms.get(),
            signal_wait_ms: self.signal_wait_time_ms.get(),
            max_wait_ms: self.max_wait_time_ms.get(),
        }
    }

    pub fn mechanism(&self) -> Option<culprit_model::waits::WaitMechanism> {
        waits::mechanism(&self.name)
    }

    pub fn source_id(&self) -> &'static str {
        crate::read_sources::activity::WAITS.id
    }

    /// `DBCC SQLPERF` can reset wait counters independently of startup without exposing a reset generation.
    pub fn reset_marker(&self) -> culprit_model::ResetMarker {
        culprit_model::ResetMarker::Unknown
    }
}

pub const WORKLOAD_GROUP_EDITIONS: &[i64] = crate::platform::BOXED_EDITIONS;
pub const WORKLOAD_GROUP_MIN_MAJOR: u32 = 17;

pub fn supports_workload_group(edition: i64, major: u32) -> bool {
    major >= WORKLOAD_GROUP_MIN_MAJOR && WORKLOAD_GROUP_EDITIONS.contains(&edition)
}

/// Probe only the named system columns. COL_LENGTH also returns NULL for invisible metadata.
pub fn inventory_columns(object: &str, prefix: &str, names: impl Iterator<Item = &'static str>) -> String {
    let values = names.map(|name| format!("(N'{name}')")).collect::<Vec<_>>().join(",");
    format!(
        "SELECT /* culprit */ N'{prefix}'+c.name AS name FROM (VALUES {values}) c(name) WHERE COL_LENGTH(N'{object}',c.name) IS NOT NULL"
    )
}

pub const TASK_SPACE_PERMISSION: &str = r#"CASE WHEN CAST(SERVERPROPERTY('EngineEdition') AS int)=5 THEN
  CASE WHEN IS_SRVROLEMEMBER('##MS_ServerStateReader##')=1
    OR HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER STATE')=1
    OR HAS_PERMS_BY_NAME(NULL,NULL,'CONTROL SERVER')=1 THEN 1
   WHEN NULLIF(CONVERT(nvarchar(32),DATABASEPROPERTYEX(DB_NAME(),'ServiceObjective')),'') IS NOT NULL
    AND CONVERT(nvarchar(32),DATABASEPROPERTYEX(DB_NAME(),'ServiceObjective')) NOT IN('Basic','S0','S1','ElasticPool','System')
    AND HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','VIEW DATABASE STATE')=1 THEN 1 ELSE 0 END
 WHEN CAST(PARSENAME(CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')),4) AS int)>=16
  THEN CASE WHEN HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE')=1 THEN 1 ELSE 0 END
 ELSE CASE WHEN HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER STATE')=1 THEN 1 ELSE 0 END END"#;

/// Managed service product versions do not identify their storage-engine feature generation. Require the
/// observed function on every route; boxed SQL Server additionally needs its documented 2019+ native layout.
pub fn supports_page_info(edition: i64, major: u32, available: bool) -> bool {
    available
        && crate::platform::EngineEdition::from_native(edition)
            .is_ok_and(|edition| edition.is_managed() || edition.is_boxed() && major >= 15)
}

pub const BLOCKING_OUTPUT_COLUMNS: &str = "1 AS output_context_collected,@output_population_visible AS output_request_population_visible,output_roster.current_requests AS output_owner_current_requests,output_roster.request_id AS output_owner_request_id,CONVERT(varchar(40),CAST(output_roster.request_generation AS datetime2),126) AS output_owner_request_generation,output_roster.wait_type AS output_owner_wait_type,output_roster.wait_ms AS output_owner_wait_ms,output_roster.sql_handle AS output_owner_sql_handle,output_roster.statement_start AS output_owner_statement_start,output_roster.statement_end AS output_owner_statement_end,output_roster.request_database_id AS output_owner_request_database_id";
// The cohort is applied before aggregation; no selected-database predicate can hide a MARS sibling.
pub const BLOCKING_OUTPUT_RELATION: &str = r#" LEFT JOIN (
 SELECT os.session_id,os.login_time,COUNT_BIG(*) AS current_requests,
  CASE WHEN COUNT_BIG(*)=1 THEN MAX(orr.request_id) END AS request_id,
  CASE WHEN COUNT_BIG(*)=1 THEN MAX(orr.start_time) END AS request_generation,
  CASE WHEN COUNT_BIG(*)=1 THEN MAX(orr.wait_type) END AS wait_type,
  CASE WHEN COUNT_BIG(*)=1 THEN MAX(CASE WHEN orr.wait_type IS NOT NULL THEN orr.wait_time END) END AS wait_ms,
  CASE WHEN COUNT_BIG(*)=1 THEN MAX(CONVERT(varchar(128),orr.sql_handle,2)) END AS sql_handle,
  CASE WHEN COUNT_BIG(*)=1 THEN MAX(orr.statement_start_offset) END AS statement_start,
  CASE WHEN COUNT_BIG(*)=1 THEN MAX(orr.statement_end_offset) END AS statement_end,
  CASE WHEN COUNT_BIG(*)=1 THEN MAX(orr.database_id) END AS request_database_id
 FROM @output_cohort.nodes('/cohort/session') oc(x)
 JOIN sys.dm_exec_sessions os ON os.session_id=oc.x.value('@id[1]','int')
  AND os.login_time=CAST(CONVERT(datetime2,oc.x.value('@login[1]','varchar(40)'),126) AS datetime)
 JOIN sys.dm_exec_requests orr ON orr.session_id=os.session_id AND @output_population_visible=1
 GROUP BY os.session_id,os.login_time) output_roster
 ON output_roster.session_id=b.session_id AND output_roster.login_time=b.login_time"#;

pub fn checked_page_wait_participants(columns: &str) -> String {
    format!(
        r#"
DECLARE /* culprit */ @targets xml=CAST(@P1 AS xml),@tasks xml=CAST(@P2 AS xml),@at datetime2=SYSUTCDATETIME();
SELECT /* culprit */ {columns},
 CONVERT(varchar(16),task.task_address,2) AS checked_task_address,
 task.session_id AS checked_task_session_id,task.request_id AS checked_task_request_id,
 task.exec_context_id AS checked_task_execution_context_id,
 w.wait_type AS checked_task_wait_type,w.resource_description AS checked_task_resource
FROM @targets.nodes('/activity/row') t(n)
CROSS APPLY(SELECT t.n.value('@ordinal[1]','int') AS ordinal,t.n.value('@session[1]','int') AS session_id,
 t.n.value('@request[1]','int') AS request_id) a
LEFT JOIN sys.dm_exec_sessions s ON s.session_id=a.session_id
LEFT JOIN sys.dm_exec_requests r ON r.session_id=a.session_id AND r.request_id=a.request_id
OUTER APPLY(SELECT n.value('@address[1]','varchar(16)') AS address,n.value('@context[1]','int') AS execution_context_id
 FROM @tasks.nodes('/tasks/task') selected(n) WHERE n.value('@ordinal[1]','int')=a.ordinal) selected
LEFT JOIN sys.dm_os_tasks task ON task.task_address=CONVERT(varbinary(8),selected.address,2)
 AND task.session_id=r.session_id AND task.request_id=r.request_id AND task.exec_context_id=selected.execution_context_id
LEFT JOIN sys.dm_os_waiting_tasks w ON w.waiting_task_address=task.task_address
 AND w.session_id=task.session_id AND w.exec_context_id=task.exec_context_id
OPTION(MAXDOP 1,LOOP JOIN)"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{agent_jobs, backup_history, declared_read::ReadRoute};

    #[test]
    fn permission_to_inspect_workload_groups_is_distinct_from_role_and_scan_opt_in() {
        assert!(supports_workload_group(3, 17));
        assert!(!supports_workload_group(3, 16));
        assert!(!supports_workload_group(5, 17));
        let boxed = crate::authority::fixture::BOXED_2022;
        assert!(!agent_jobs::available(boxed, ReadRoute::Scan));
        assert!(agent_jobs::available(boxed, ReadRoute::OptInScan));
        assert!(!backup_history::available(boxed, ReadRoute::OptInScan));
        assert!(backup_history::available(boxed, ReadRoute::Selected));
    }

    fn wait_sample(total_ms: u64) -> WaitSample {
        WaitSample {
            name: waits::CLIENT_RESULT_OUTPUT_WAIT.into(),
            scope: culprit_model::MeasurementScope::Server,
            waiting_tasks_count: culprit_model::Counter::new(2),
            wait_time_ms: culprit_model::Counter::new(total_ms),
            signal_wait_time_ms: culprit_model::Counter::new(1),
            max_wait_time_ms: culprit_model::Counter::new(10),
        }
    }

    #[test]
    fn duplicate_wait_keys_cannot_mask_a_reset_at_either_endpoint() {
        let before = wait_sample(15);
        let after = wait_sample(20);
        for duplicate in [wait_sample(12), wait_sample(20)] {
            let pair = [duplicate, after.clone()];
            assert!(waits::deltas(std::slice::from_ref(&before), &pair).is_err());
            assert!(waits::deltas(&pair, std::slice::from_ref(&after)).is_err());
        }
    }

    #[test]
    fn wait_sample_declares_unknown_reset_marker_and_native_mechanism() {
        let sample = wait_sample(15);
        assert_eq!(sample.reset_marker(), culprit_model::ResetMarker::Unknown);
        assert_eq!(sample.source_id(), crate::read_sources::activity::WAITS.id);
        assert_eq!(sample.mechanism(), Some(culprit_model::waits::WaitMechanism::ClientResultOutput));
    }

    #[test]
    fn mssql_lock_names_and_waits_read_as_words() {
        use culprit_protocol::activity::LockWait;
        use culprit_protocol::blocking::{lock_kind_in, lock_phrase_in};

        let profile = &culprit_mssql_portable::PROFILE;
        assert_eq!(lock_phrase_in::<(), _>(profile, Some("LCK_M_SCH_M"), None).unwrap(), "a schema-change lock");
        assert_eq!(lock_phrase_in::<(), _>(profile, Some("PAGEIOLATCH_SH"), None).unwrap(), "PAGEIOLATCH_SH");

        let mut out = Vec::new();
        for mode in ["S", "U", "X", "IS", "IU", "IX", "SIX", "SCH_S", "SCH_M", "BU", "RangeS_S", "Z"] {
            let wait = format!("LCK_M_{mode}");
            out.push(format!("{wait}: {}", lock_kind_in::<(), _>(profile, Some(&wait), None).unwrap()));
        }
        let on: LockWait<()> = LockWait {
            session: "1".into(),
            mode: None,
            resource: None,
            object: Some("shop.orders".into()),
            index: None,
            native: None,
        };
        out.push(format!("object only: {}", lock_phrase_in(profile, None, Some(&on)).unwrap()));
        assert_eq!(
            out.join("\n"),
            r#"LCK_M_S: a shared lock
LCK_M_U: an update lock
LCK_M_X: an exclusive lock
LCK_M_IS: an intent-shared lock
LCK_M_IU: an intent-update lock
LCK_M_IX: an intent-exclusive lock
LCK_M_SIX: a shared-and-intent lock
LCK_M_SCH_S: a schema-stability lock
LCK_M_SCH_M: a schema-change lock
LCK_M_BU: a bulk-load lock
LCK_M_RangeS_S: a key-range lock
LCK_M_Z: a lock
object only: a lock on shop.orders"#
        );
    }
}

//! SQL Server native replica inventories and recovery gates.
pub mod reads;
use culprit_model::{
    MeasurementScope, SharedResourceKind,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{CollectionTarget, SourcePartition};
pub mod hyperscale;
pub mod recovery;
mod report;
pub mod samples;
pub mod scan;

/// The native local read and coverage of each selected replication family.
pub struct ReplicationFrame {
    pub context: culprit_protocol::NativeReadContext,
    pub scope: Option<hyperscale::MssqlReplicationScope>,
    pub rows: Vec<samples::ReplicationPoint>,
    pub sources: Vec<culprit_model::StateSourceCoverage>,
}

pub const MSSQL_REPLICATION_STATE_SOURCE: &str = "replication-state";
pub const MAX_REPLICAS: usize = 1024;
pub const LAYOUT: &str = r#"SELECT CAST(SERVERPROPERTY('IsHadrEnabled') AS int) AS hadr_enabled,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns
 WHERE object_id=OBJECT_ID(N'sys.dm_hadr_database_replica_states') AND name=N'secondary_lag_seconds')
 THEN 1 ELSE 0 END AS lag_column,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns
 WHERE object_id=OBJECT_ID(N'sys.dm_hadr_database_replica_states') AND name=N'is_primary_replica')
 THEN 1 ELSE 0 END AS primary_column,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.availability_groups') AND name=N'is_distributed') THEN 1 ELSE 0 END AS distributed_column,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.availability_groups') AND name=N'basic_features') THEN 1 ELSE 0 END AS basic_column,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.availability_groups') AND name=N'dtc_support') THEN 1 ELSE 0 END AS dtc_column,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.availability_groups') AND name=N'db_failover') THEN 1 ELSE 0 END AS database_failover_column,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.availability_groups') AND name=N'cluster_type') THEN 1 ELSE 0 END AS cluster_column,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.availability_groups') AND name=N'required_synchronized_secondaries_to_commit') THEN 1 ELSE 0 END AS required_secondaries_column,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.availability_groups') AND name=N'sequence_number') THEN 1 ELSE 0 END AS sequence_column,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.availability_replicas') AND name=N'seeding_mode') THEN 1 ELSE 0 END AS seeding_column,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.availability_replicas') AND name=N'read_write_routing_url') THEN 1 ELSE 0 END AS read_write_routing_column"#;
pub const GEO: &str = r#"SELECT link_guid AS link_id, partner_server, partner_database, role,
 role_desc AS native_role, secondary_allow_connections,
 secondary_allow_connections_desc AS native_secondary_allow_connections,
 replication_state AS state, replication_state_desc AS native_state,
 CASE WHEN role=0 THEN replication_lag_sec END AS lag_seconds,
 CASE WHEN role=0 THEN CONVERT(varchar(40),last_replication,127) END AS last_replication_at,
 CONVERT(varchar(40),last_commit,127) AS last_commit_at
 FROM sys.dm_geo_replication_link_status OPTION(MAXDOP 1)"#;

/// `secondary_lag_seconds` came with SQL Server 2016. Azure SQL has it whatever version it reports.
pub fn measures_seconds(server: &culprit_model::ServerInfo) -> bool {
    server.platform().is_some_and(|platform| platform.is_azure_sql())
        || culprit_model::version_at_least(&server.version, [13, 0, 0])
}

#[derive(Default)]
pub struct AvailabilityColumns {
    pub lag: bool,
    pub primary_role: bool,
    pub distributed: bool,
    pub basic: bool,
    pub dtc: bool,
    pub database_failover: bool,
    pub cluster: bool,
    pub required_secondaries: bool,
    pub sequence: bool,
    pub seeding: bool,
    pub read_write_routing: bool,
}

pub fn availability_sql(columns: AvailabilityColumns) -> String {
    availability_sql_for_scope(columns, false)
}
pub fn availability_sql_for_scope(columns: AvailabilityColumns, local_only: bool) -> String {
    let frame = if local_only { "CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS recovery_observed_at," } else { "" };
    let local = if local_only { " AND drs.is_local=1" } else { "" };
    let lag = if columns.lag { "drs.secondary_lag_seconds" } else { "CAST(NULL AS bigint)" };
    let primary = if columns.primary_role { "CAST(drs.is_primary_replica AS int)" } else { "CAST(NULL AS int)" };
    let distributed = optional_column(columns.distributed, "ag.is_distributed", "bit");
    let basic = optional_column(columns.basic, "ag.basic_features", "bit");
    let dtc = optional_column(columns.dtc, "ag.dtc_support", "bit");
    let database_failover = optional_column(columns.database_failover, "ag.db_failover", "bit");
    let cluster = optional_column(columns.cluster, "ag.cluster_type", "tinyint");
    let native_cluster = optional_column(columns.cluster, "ag.cluster_type_desc", "nvarchar(60)");
    let required_secondaries =
        optional_column(columns.required_secondaries, "ag.required_synchronized_secondaries_to_commit", "int");
    let sequence = optional_column(columns.sequence, "ag.sequence_number", "bigint");
    let seeding = optional_column(columns.seeding, "ar.seeding_mode", "tinyint");
    let native_seeding = optional_column(columns.seeding, "ar.seeding_mode_desc", "nvarchar(60)");
    let read_write_routing = optional_column(columns.read_write_routing, "ar.read_write_routing_url", "nvarchar(256)");
    format!(
        r#"SELECT {frame}drs.group_id, drs.group_database_id, drs.replica_id,
 drs.database_id, DB_NAME(drs.database_id) AS database_name,
 ar.replica_server_name AS native_name, CAST(drs.is_local AS int) AS is_local,
 {primary} AS is_primary,
 drs.synchronization_state AS state, drs.synchronization_state_desc AS native_state,
 ar.availability_mode AS mode, ar.availability_mode_desc AS native_mode,
 CAST(drs.is_suspended AS int) AS is_suspended, drs.suspend_reason, drs.synchronization_health,
 drs.is_commit_participant, drs.database_state, drs.database_state_desc AS native_database_state,
 drs.synchronization_health_desc AS native_synchronization_health, drs.suspend_reason_desc AS native_suspend_reason,
 drs.log_send_queue_size AS log_send_queue_kb, drs.redo_queue_size AS redo_queue_kb,
 drs.log_send_rate AS log_send_rate_kb_per_second, drs.redo_rate AS redo_rate_kb_per_second,
 {lag} AS secondary_lag_seconds, drs.filestream_send_rate AS filestream_send_rate_kb_per_second,
 drs.low_water_mark_for_ghosts,
 CONVERT(varchar(25),drs.recovery_lsn) AS recovery_lsn, CONVERT(varchar(25),drs.truncation_lsn) AS truncation_lsn,
 CONVERT(varchar(25),drs.last_sent_lsn) AS last_sent_lsn, CONVERT(varchar(25),drs.last_received_lsn) AS last_received_lsn,
 CONVERT(varchar(25),drs.last_hardened_lsn) AS last_hardened_lsn, CONVERT(varchar(25),drs.last_redone_lsn) AS last_redone_lsn,
 CONVERT(varchar(25),drs.end_of_log_lsn) AS end_of_log_lsn, CONVERT(varchar(25),drs.last_commit_lsn) AS last_commit_lsn,
 CONVERT(varchar(40),drs.last_sent_time,126) AS last_sent_without_offset,
 CONVERT(varchar(40),drs.last_received_time,126) AS last_received_without_offset,
 CONVERT(varchar(40),drs.last_hardened_time,126) AS last_hardened_without_offset,
 CONVERT(varchar(40),drs.last_redone_time,126) AS last_redone_without_offset,
 CONVERT(varchar(40),drs.last_commit_time,126) AS last_commit_without_offset,
 ag.group_id AS group_catalog_id, ags.group_id AS group_state_id,
 ag.name AS group_name, ags.primary_replica AS group_primary_replica,
 ags.primary_recovery_health AS group_primary_recovery_health,
 ags.primary_recovery_health_desc AS group_native_primary_recovery_health,
 ags.secondary_recovery_health AS group_secondary_recovery_health,
 ags.secondary_recovery_health_desc AS group_native_secondary_recovery_health,
 ags.synchronization_health AS group_synchronization_health,
 ags.synchronization_health_desc AS group_native_synchronization_health,
 ag.failure_condition_level AS group_failure_condition_level, ag.health_check_timeout AS group_health_check_timeout_ms,
 ag.automated_backup_preference AS group_automated_backup_preference,
 ag.automated_backup_preference_desc AS group_native_automated_backup_preference,
 {distributed} AS group_is_distributed, {basic} AS group_is_basic, {dtc} AS group_dtc_support,
 {database_failover} AS group_database_failover, {cluster} AS group_cluster_type,
 {native_cluster} AS group_native_cluster_type, {required_secondaries} AS group_required_secondaries,
 {sequence} AS group_configuration_sequence,
 ar.replica_id AS replica_catalog_id, ars.replica_id AS replica_state_id,
 ars.role AS replica_role, ars.role_desc AS replica_native_role,
 ars.operational_state AS replica_operational_state, ars.operational_state_desc AS replica_native_operational_state,
 ars.connected_state AS replica_connected_state, ars.connected_state_desc AS replica_native_connected_state,
 ars.recovery_health AS replica_recovery_health, ars.recovery_health_desc AS replica_native_recovery_health,
 ars.synchronization_health AS replica_synchronization_health,
 ars.synchronization_health_desc AS replica_native_synchronization_health,
 ars.last_connect_error_number AS replica_last_connect_error_number,
 CONVERT(varchar(40),ars.last_connect_error_timestamp,126) AS replica_last_connect_error_without_offset,
 ar.failover_mode AS replica_failover_mode, ar.failover_mode_desc AS replica_native_failover_mode,
 ar.session_timeout AS replica_session_timeout_seconds,
 ar.primary_role_allow_connections AS replica_primary_role_allow_connections,
 ar.primary_role_allow_connections_desc AS replica_native_primary_role_allow_connections,
 ar.secondary_role_allow_connections AS replica_secondary_role_allow_connections,
 ar.secondary_role_allow_connections_desc AS replica_native_secondary_role_allow_connections,
 {seeding} AS replica_seeding_mode, {native_seeding} AS replica_native_seeding_mode,
 ar.endpoint_url AS replica_endpoint_url, ar.read_only_routing_url AS replica_read_only_routing_url,
 {read_write_routing} AS replica_read_write_routing_url, ar.backup_priority AS replica_backup_priority,
 CONVERT(varchar(40),ar.create_date,126) AS replica_created_without_offset,
 CONVERT(varchar(40),ar.modify_date,126) AS replica_modified_without_offset
 FROM sys.dm_hadr_database_replica_states drs
 LEFT JOIN sys.availability_replicas ar ON ar.replica_id=drs.replica_id AND ar.group_id=drs.group_id
 LEFT JOIN sys.dm_hadr_availability_replica_states ars ON ars.replica_id=drs.replica_id AND ars.group_id=drs.group_id
 LEFT JOIN sys.availability_groups ag ON ag.group_id=drs.group_id
 LEFT JOIN sys.dm_hadr_availability_group_states ags ON ags.group_id=drs.group_id
 WHERE drs.database_id=DB_ID(){local} OPTION(MAXDOP 1)"#
    )
}
fn optional_column(available: bool, expression: &'static str, native_type: &'static str) -> String {
    if available { expression.into() } else { format!("CAST(NULL AS {native_type})") }
}

pub fn azure_state_sql(database_id: u32, columns: &str, lookahead_rows: usize) -> String {
    let replica = crate::replica::ID_EXPRESSION;
    // No pool enumeration, quorum fields, row reads or catalog joins. TOP2 is an ambiguity witness, not a server-work bound.
    format!(
        r#"DECLARE /* culprit */ @database_id int=DB_ID(),@observer uniqueidentifier={replica},
 @at datetime2(7)=SYSUTCDATETIME(),@updateability nvarchar(60)=CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),N'Updateability'));
 IF @database_id IS NULL OR @database_id<>{database_id} THROW 50000,N'culprit',1;
 SELECT /* culprit */ @database_id AS selected_database_id,CONVERT(varchar(36),@observer) AS observer_replica_id,
 @updateability AS updateability,CONVERT(varchar(40),@at,127)+'Z' AS observed_at,
 CASE WHEN d.replica_id IS NULL THEN 0 ELSE 1 END AS state_present,
 d.database_id,d.group_id,d.group_database_id,d.replica_id,d.is_local,d.is_primary_replica AS is_primary,
 d.synchronization_state AS state,d.synchronization_state_desc AS native_state,
 CAST(NULL AS tinyint) AS mode,CAST(NULL AS nvarchar(60)) AS native_mode,
 d.is_commit_participant,d.synchronization_health,d.synchronization_health_desc AS native_synchronization_health,
 d.database_state,d.database_state_desc AS native_database_state,d.is_suspended,d.suspend_reason,d.suspend_reason_desc AS native_suspend_reason,
 d.log_send_queue_size AS log_send_queue_kb,d.log_send_rate AS log_send_rate_kb_per_second,
 d.redo_queue_size AS redo_queue_kb,d.redo_rate AS redo_rate_kb_per_second,d.secondary_lag_seconds,
 d.filestream_send_rate AS filestream_send_rate_kb_per_second,d.low_water_mark_for_ghosts,
 CONVERT(varchar(25),d.recovery_lsn) AS recovery_lsn,CONVERT(varchar(25),d.truncation_lsn) AS truncation_lsn,
 CONVERT(varchar(25),d.last_sent_lsn) AS last_sent_lsn,CONVERT(varchar(25),d.last_received_lsn) AS last_received_lsn,
 CONVERT(varchar(25),d.last_hardened_lsn) AS last_hardened_lsn,CONVERT(varchar(25),d.last_redone_lsn) AS last_redone_lsn,
 CONVERT(varchar(25),d.end_of_log_lsn) AS end_of_log_lsn,CONVERT(varchar(25),d.last_commit_lsn) AS last_commit_lsn,
 CONVERT(varchar(40),d.last_sent_time,126) AS last_sent_without_offset,
 CONVERT(varchar(40),d.last_received_time,126) AS last_received_without_offset,
 CONVERT(varchar(40),d.last_hardened_time,126) AS last_hardened_without_offset,
 CONVERT(varchar(40),d.last_redone_time,126) AS last_redone_without_offset,
 CONVERT(varchar(40),d.last_commit_time,126) AS last_commit_without_offset
 FROM (VALUES(1)) a(v) OUTER APPLY(SELECT TOP({lookahead_rows}) {columns} FROM sys.dm_database_replica_states
 WHERE database_id=@database_id AND is_local=1 AND replica_id=@observer) d OPTION(MAXDOP 1)"#
    )
}

pub fn hyperscale_sql(limit: usize, database_id: u32) -> String {
    // Explicit DB_ID only. NULL would widen a pooled invocation. TOP bounds retained rows, not internal work.
    // https://learn.microsoft.com/sql/relational-databases/system-functions/sys-dm-hs-database-replicas
    let replica = crate::replica::ID_EXPRESSION;
    format!(
        r#"DECLARE /* culprit */ @selected_database_id int=DB_ID(),@at datetime2(7)=SYSUTCDATETIME(),
 @replica uniqueidentifier={replica},
 @updateability nvarchar(60)=CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),N'Updateability'));
 IF @selected_database_id IS NULL OR @selected_database_id<>{database_id} THROW 50000,N'culprit',1;
 SELECT /* culprit */ @selected_database_id AS selected_database_id,CONVERT(varchar(36),@replica) AS observer_replica_id,
 @updateability AS updateability,CONVERT(varchar(40),@at,127)+'Z' AS observed_at,
 CASE WHEN r.replica_id IS NULL THEN 0 ELSE 1 END AS topology_present,
 CONVERT(varchar(36),r.replica_id) AS replica_id,r.replica_server_name,r.replica_database_name,r.is_local,
 r.replica_role,r.replica_role_desc AS native_role,r.local_database_id,CONVERT(varchar(36),r.parent_replica_id) AS parent_replica_id
 FROM (VALUES(1)) anchor(v) OUTER APPLY(SELECT TOP({limit}) replica_id,replica_server_name,replica_database_name,is_local,
 replica_role,replica_role_desc,local_database_id,parent_replica_id
 FROM sys.dm_hs_database_replicas(@selected_database_id)) r OPTION(MAXDOP 1)"#
    )
}

pub const fn permits_local_recovery(edition: i64, major: u32, writable: Option<bool>) -> bool {
    crate::platform::qualified_enterprise_2022(edition, major) && matches!(writable, Some(false))
}

pub fn confirms_local_secondary(
    writable: Option<bool>,
    is_local: Option<bool>,
    is_primary: Option<bool>,
    role: Option<u8>,
) -> bool {
    use crate::platform::{ObservedDatabaseRole, database_role};
    is_local == Some(true)
        && role == Some(2)
        && database_role(writable, is_primary.map(|primary| !primary)) == ObservedDatabaseRole::ReadableSecondary
}

/// Source coverage determines which independent replica limitations apply.
pub fn coverage_limitations(sources: &[culprit_model::StateSourceCoverage]) -> Vec<String> {
    let has_source = |id| sources.iter().any(|source| source.source == id);
    let mut limitations = Vec::new();
    if has_source(hyperscale::MSSQL_HYPERSCALE_REPLICAS_SOURCE) {
        limitations.push(culprit_model::t!("view.replication.mssql.hyperscale.limit"));
    }
    if has_source(samples::MSSQL_AZURE_REPLICA_STATE_SOURCE) {
        limitations.push(culprit_model::t!("view.replication.mssql.azure_local.limit"));
    }
    limitations
}

pub fn database_conditions(
    suspended: Option<bool>,
    state: Option<u8>,
    connected: Option<u8>,
) -> Vec<culprit_model::replication::ReplicationCondition> {
    use culprit_model::replication::ReplicationCondition;
    let mut conditions = Vec::new();
    if suspended == Some(true) {
        conditions.push(ReplicationCondition::MovementSuspended);
    }
    if state == Some(0) {
        conditions.push(ReplicationCondition::NotSynchronizing);
    }
    if connected == Some(0) {
        conditions.push(ReplicationCondition::Disconnected);
    }
    conditions
}

pub fn geo_conditions(state: Option<u8>) -> Vec<culprit_model::replication::ReplicationCondition> {
    use culprit_model::replication::ReplicationCondition;
    if state == Some(4) { vec![ReplicationCondition::MovementSuspended] } else { Vec::new() }
}

pub fn incident_measurement(
    target: &CollectionTarget,
    partition: &SourcePartition,
    source: &str,
) -> Option<MeasurementScope> {
    if source != MSSQL_REPLICATION_STATE_SOURCE || !target.database().is_some_and(|db| db.engine == crate::ID) {
        return None;
    }
    partition.diagnostic_member(target, |kind| kind == SharedResourceKind::Instance).ok()?;
    Some(MeasurementScope::Database)
}

pub fn movement_suspended_title(replica: &str, reason: Option<&str>) -> Message {
    match reason.map(MessageValue::state_word) {
        Some(reason) => message!("incident.native.ag.reason", replica = replica, reason = reason),
        None => message!("incident.native.ag.suspended", replica = replica),
    }
}

pub fn movement_suspended_guidance() -> Message {
    message!("incident.native.ag.next")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shared_copy_shows_why_a_later_sql_server_suspended_a_database() {
        let shown = |reason: &str| {
            let title = movement_suspended_title("secondary", Some(reason));
            title.shared(culprit_mssql_portable::PROFILE.grammar()).unwrap().render()
        };
        assert!(shown("SUSPEND_FROM_USER").contains("SUSPEND_FROM_USER"));
        assert!(shown("SUSPEND_FROM_SEEDING").contains("SUSPEND_FROM_SEEDING"));
        assert!(!shown("no row for 'alice'").contains("alice"));
    }

    #[test]
    fn a_copys_seconds_are_measured_from_2016_and_in_azure() {
        use culprit_check_kit::test_support::ScanFixture;
        let measured = |version: &str, platform| {
            let scan = ScanFixture::shipped(&culprit_mssql_portable::PROFILE).with(|fields| {
                fields.server.version = version.into();
                fields.server.platform = platform;
            });
            measures_seconds(&scan.admit().base().fields().server)
        };
        assert_eq!([measured("12.0.6024.0", None), measured("13.0.1601.5", None)], [false, true]);
        assert!(measured("12.0.2000.8", Some(culprit_model::Platform::AzureSqlDatabase)));
        assert!(!measured("12.0.6024.0", Some(culprit_model::Platform::AmazonRds)));
    }

    #[test]
    fn declared_topology_coverage_keeps_limitations_for_unavailable_sources_in_report_order() {
        let unavailable = |id: &str| {
            culprit_model::StateSourceCoverage::unavailable(id.into(), culprit_model::ErrorCode::PermissionDenied, None)
        };
        let sources = [
            unavailable(samples::MSSQL_AZURE_REPLICA_STATE_SOURCE),
            unavailable(samples::AVAILABILITY_STATE_SOURCE),
            unavailable(hyperscale::MSSQL_HYPERSCALE_REPLICAS_SOURCE),
        ];
        assert_eq!(
            coverage_limitations(&sources),
            vec![
                culprit_model::t!("view.replication.mssql.hyperscale.limit"),
                culprit_model::t!("view.replication.mssql.azure_local.limit"),
            ],
        );
        assert!(coverage_limitations(&sources[1..2]).is_empty());
    }

    #[test]
    fn a_geo_copy_stands_still_only_when_it_is_suspended() {
        use culprit_model::replication::ReplicationCondition;
        assert_eq!(geo_conditions(Some(4)), [ReplicationCondition::MovementSuspended]);
        for state in [None, Some(0), Some(1), Some(2), Some(3), Some(5)] {
            assert!(geo_conditions(state).is_empty(), "{state:?}");
        }
    }

    #[test]
    fn readable_secondary_recovery_requires_matching_role_and_platform_evidence() {
        assert!(permits_local_recovery(3, 16, Some(false)));
        for (edition, major, writable) in
            [(3, 15, Some(false)), (8, 16, Some(false)), (3, 16, None), (3, 16, Some(true))]
        {
            assert!(!permits_local_recovery(edition, major, writable));
        }
        assert!(confirms_local_secondary(Some(false), Some(true), Some(false), Some(2)));
        for (local, primary, role) in [
            (None, Some(false), Some(2)),
            (Some(true), None, Some(2)),
            (Some(true), Some(true), Some(2)),
            (Some(true), Some(false), None),
        ] {
            assert!(!confirms_local_secondary(Some(false), local, primary, role));
        }
    }
}

//! SQL Server availability-group, geo-replication, Azure, and Hyperscale replication samples.
use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct AvailabilityReplicaSample {
    pub group_id: String,
    pub group_database_id: String,
    pub replica_id: String,
    pub database_id: Option<u32>,
    pub database_name: Option<String>,
    /// Group/replica health rolls up other databases too; it is contextual, not this database's work.
    pub group: Option<Box<AvailabilityGroupContext>>,
    pub replica: Option<Box<AvailabilityReplicaContext>>,
    pub native_name: Option<String>,
    pub is_local: Option<bool>,
    #[serde(flatten)]
    #[ts(flatten)]
    pub progress: MssqlReplicaDatabaseProgress,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct AvailabilityGroupContext {
    pub catalog_observed: bool,
    pub state_observed: bool,
    pub name: Option<String>,
    pub primary_replica: Option<String>,
    pub primary_recovery_health: Option<u8>,
    pub native_primary_recovery_health: Option<String>,
    pub secondary_recovery_health: Option<u8>,
    pub native_secondary_recovery_health: Option<String>,
    pub synchronization_health: Option<u8>,
    pub native_synchronization_health: Option<String>,
    pub failure_condition_level: Option<u8>,
    pub health_check_timeout_ms: Option<String>,
    pub automated_backup_preference: Option<u8>,
    pub native_automated_backup_preference: Option<String>,
    pub is_distributed: Option<bool>,
    pub is_basic: Option<bool>,
    pub dtc_support: Option<bool>,
    pub database_failover: Option<bool>,
    pub cluster_type: Option<u8>,
    pub native_cluster_type: Option<String>,
    pub required_synchronized_secondaries_to_commit: Option<String>,
    pub configuration_sequence: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct AvailabilityReplicaContext {
    pub catalog_observed: bool,
    pub state_observed: bool,
    pub role: Option<u8>,
    pub native_role: Option<String>,
    pub operational_state: Option<u8>,
    pub native_operational_state: Option<String>,
    pub connected_state: Option<u8>,
    pub native_connected_state: Option<String>,
    pub recovery_health: Option<u8>,
    pub native_recovery_health: Option<String>,
    pub synchronization_health: Option<u8>,
    pub native_synchronization_health: Option<String>,
    /// Native numeric metadata only; error descriptions can contain private host and login details.
    pub last_connect_error_number: Option<i32>,
    pub last_connect_error_without_offset: Option<String>,
    pub failover_mode: Option<u8>,
    pub native_failover_mode: Option<String>,
    pub session_timeout_seconds: Option<String>,
    pub primary_role_allow_connections: Option<u8>,
    pub native_primary_role_allow_connections: Option<String>,
    pub secondary_role_allow_connections: Option<u8>,
    pub native_secondary_role_allow_connections: Option<String>,
    pub seeding_mode: Option<u8>,
    pub native_seeding_mode: Option<String>,
    pub endpoint_url: Option<String>,
    pub read_only_routing_url: Option<String>,
    pub read_write_routing_url: Option<String>,
    pub backup_priority: Option<u8>,
    pub created_without_offset: Option<String>,
    pub modified_without_offset: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct GeoReplicationSample {
    pub link_id: String,
    pub partner_server: Option<String>,
    pub partner_database: Option<String>,
    /// Native local-endpoint role: 0 primary, 1 secondary. Other codes remain unknown.
    pub role: Option<u8>,
    pub native_role: Option<String>,
    pub state: Option<u8>,
    pub native_state: Option<String>,
    /// These measurements are available on the primary only; absence is never zero lag.
    pub lag_seconds: Option<String>,
    pub last_replication_at: Option<String>,
    pub secondary_allow_connections: Option<u8>,
    pub native_secondary_allow_connections: Option<String>,
    /// Local endpoint's last committed transaction time, retaining its native offset as an instant.
    pub last_commit_at: Option<String>,
}

impl AvailabilityGroupContext {
    pub fn is_valid(&self) -> bool {
        (self.catalog_observed || self.state_observed)
            && [
                &self.name,
                &self.primary_replica,
                &self.native_primary_recovery_health,
                &self.native_secondary_recovery_health,
                &self.native_synchronization_health,
                &self.native_automated_backup_preference,
                &self.native_cluster_type,
            ]
            .into_iter()
            .flatten()
            .all(|value| native_name(value))
            && [
                &self.health_check_timeout_ms,
                &self.required_synchronized_secondaries_to_commit,
                &self.configuration_sequence,
            ]
            .into_iter()
            .flatten()
            .all(|value| valid_counter(value))
            && (self.state_observed
                || (self.primary_replica.is_none()
                    && self.primary_recovery_health.is_none()
                    && self.native_primary_recovery_health.is_none()
                    && self.secondary_recovery_health.is_none()
                    && self.native_secondary_recovery_health.is_none()
                    && self.synchronization_health.is_none()
                    && self.native_synchronization_health.is_none()))
            && (self.catalog_observed
                || (self.name.is_none()
                    && self.failure_condition_level.is_none()
                    && self.health_check_timeout_ms.is_none()
                    && self.automated_backup_preference.is_none()
                    && self.native_automated_backup_preference.is_none()
                    && self.is_distributed.is_none()
                    && self.is_basic.is_none()
                    && self.dtc_support.is_none()
                    && self.database_failover.is_none()
                    && self.cluster_type.is_none()
                    && self.native_cluster_type.is_none()
                    && self.required_synchronized_secondaries_to_commit.is_none()
                    && self.configuration_sequence.is_none()))
    }
}

impl AvailabilityReplicaContext {
    pub fn is_valid(&self) -> bool {
        (self.catalog_observed || self.state_observed)
            && [
                &self.native_role,
                &self.native_operational_state,
                &self.native_connected_state,
                &self.native_recovery_health,
                &self.native_synchronization_health,
                &self.native_failover_mode,
                &self.native_primary_role_allow_connections,
                &self.native_secondary_role_allow_connections,
                &self.native_seeding_mode,
                &self.endpoint_url,
                &self.read_only_routing_url,
                &self.read_write_routing_url,
            ]
            .into_iter()
            .flatten()
            .all(|value| native_name(value))
            && self.session_timeout_seconds.as_deref().is_none_or(valid_counter)
            && [&self.last_connect_error_without_offset, &self.created_without_offset, &self.modified_without_offset]
                .into_iter()
                .flatten()
                .all(|value| local_time(value))
            && (self.state_observed
                || (self.role.is_none()
                    && self.native_role.is_none()
                    && self.operational_state.is_none()
                    && self.native_operational_state.is_none()
                    && self.connected_state.is_none()
                    && self.native_connected_state.is_none()
                    && self.recovery_health.is_none()
                    && self.native_recovery_health.is_none()
                    && self.synchronization_health.is_none()
                    && self.native_synchronization_health.is_none()
                    && self.last_connect_error_number.is_none()
                    && self.last_connect_error_without_offset.is_none()))
            && (self.catalog_observed
                || (self.failover_mode.is_none()
                    && self.native_failover_mode.is_none()
                    && self.session_timeout_seconds.is_none()
                    && self.primary_role_allow_connections.is_none()
                    && self.native_primary_role_allow_connections.is_none()
                    && self.secondary_role_allow_connections.is_none()
                    && self.native_secondary_role_allow_connections.is_none()
                    && self.seeding_mode.is_none()
                    && self.native_seeding_mode.is_none()
                    && self.endpoint_url.is_none()
                    && self.read_only_routing_url.is_none()
                    && self.read_write_routing_url.is_none()
                    && self.backup_priority.is_none()
                    && self.created_without_offset.is_none()
                    && self.modified_without_offset.is_none()))
    }
}

pub(super) fn engine_replication_key(fact: &crate::facts::EngineFact) -> String {
    match fact {
        crate::facts::EngineFact::Mssql(mssql) => match mssql {
            crate::facts::MssqlFact::AzureReplicaState(row) => {
                format!("azure-local:{}:{}", row.database_id, row.replica_id.to_ascii_lowercase())
            }
            crate::facts::MssqlFact::AvailabilityGroup(row) => {
                format!("ag:{}:{}:{}", row.group_id, row.group_database_id, row.replica_id)
            }
            crate::facts::MssqlFact::GeoLink(row) => format!("geo:{}", row.link_id),
            crate::facts::MssqlFact::HyperscaleReplica(row) => format!(
                "hs:{}:{}:{}",
                row.observer_replica_id.to_ascii_lowercase(),
                row.selected_database_id,
                row.replica_id.to_ascii_lowercase()
            ),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

pub(super) fn engine_replication_is_valid(fact: &crate::facts::EngineFact) -> bool {
    match fact {
        crate::facts::EngineFact::Mssql(mssql) => match mssql {
            crate::facts::MssqlFact::HyperscaleReplica(row) => row.is_valid(),
            crate::facts::MssqlFact::AzureReplicaState(row) => row.is_valid(),
            crate::facts::MssqlFact::AvailabilityGroup(row) => {
                [&row.group_id, &row.group_database_id, &row.replica_id].into_iter().all(|id| native_guid(id))
                    && row.database_id != Some(0)
                    && row.group.as_deref().is_none_or(AvailabilityGroupContext::is_valid)
                    && row.replica.as_deref().is_none_or(AvailabilityReplicaContext::is_valid)
                    && [&row.native_name, &row.database_name].into_iter().flatten().all(|value| native_name(value))
                    && row.progress.is_valid()
            }
            crate::facts::MssqlFact::GeoLink(row) => {
                native_guid(&row.link_id)
                    && [
                        &row.partner_server,
                        &row.partner_database,
                        &row.native_state,
                        &row.native_role,
                        &row.native_secondary_allow_connections,
                    ]
                    .into_iter()
                    .flatten()
                    .all(|value| native_name(value))
                    && row.lag_seconds.as_deref().is_none_or(valid_counter)
                    && row.last_replication_at.as_deref().is_none_or(|at| at.len() <= 64 && canonical_time(at).is_ok())
                    && row.last_commit_at.as_deref().is_none_or(|at| at.len() <= 64 && canonical_time(at).is_ok())
                    && (row.role == Some(0) || (row.lag_seconds.is_none() && row.last_replication_at.is_none()))
            }
            _ => false,
        },
        _ => false,
    }
}

pub(super) fn observation_source_matches_fact(source: &str, fact: &ReplicationFact) -> bool {
    let is_hyperscale = matches!(
        fact,
        ReplicationFact::EngineId(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::HyperscaleReplica(_)))
    );
    let is_azure = matches!(
        fact,
        ReplicationFact::EngineId(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::AzureReplicaState(_)))
    );
    (is_hyperscale == (source == MSSQL_HYPERSCALE_REPLICAS_SOURCE))
        && (is_azure == (source == MSSQL_AZURE_REPLICA_STATE_SOURCE))
}

pub(super) fn fact_fits_source(fact: &ReplicationFact, source: &CollectionDescription) -> bool {
    match fact {
        ReplicationFact::EngineId(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::HyperscaleReplica(
            point,
        ))) => {
            let Ok(Some(scope)) = mssql_replication_scope(source) else { return false };
            NativeReadContext::from_snapshot(source).is_ok_and(|context| point.fits_read(scope, &context))
        }
        ReplicationFact::EngineId(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::AzureReplicaState(
            point,
        ))) => {
            let Ok(Some(scope)) = mssql_replication_scope(source) else { return false };
            NativeReadContext::from_snapshot(source).is_ok_and(|context| point.fits_read(scope, &context))
        }
        _ => true,
    }
}

pub(in crate::telemetry) fn mssql_fact_fits_snapshot_read(
    fact: &ReplicationFact,
    mssql_scope: Option<&MssqlReplicationScope>,
    native_context: Option<&NativeReadContext>,
) -> bool {
    match fact {
        ReplicationFact::EngineId(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::HyperscaleReplica(
            point,
        ))) => mssql_scope.zip(native_context).is_some_and(|(scope, context)| point.fits_read(scope, context)),
        ReplicationFact::EngineId(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::AzureReplicaState(
            point,
        ))) => mssql_scope.zip(native_context).is_some_and(|(scope, context)| point.fits_read(scope, context)),
        _ => true,
    }
}

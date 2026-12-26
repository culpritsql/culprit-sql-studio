//! Source-owned replication samples and the population each sample can establish.
use super::hyperscale::{MSSQL_HYPERSCALE_REPLICAS_SOURCE, MssqlHyperscaleReplica, MssqlReplicationScope};
use super::reads::Selection;
use culprit_model::{
    Counter,
    error::{ExpectedValue, FoundValue, RefusedAnswer},
    identity::native_guid,
    time::{ObservationBounds, canonical_time},
};
use culprit_protocol::{NativeReadContext, NativeRecordIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const AVAILABILITY_STATE_SOURCE: &str = crate::read_sources::replication::AVAILABILITY_GROUP_STATE.id;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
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
    pub health_check_timeout_ms: Option<Counter>,
    pub automated_backup_preference: Option<u8>,
    pub native_automated_backup_preference: Option<String>,
    pub is_distributed: Option<bool>,
    pub is_basic: Option<bool>,
    pub dtc_support: Option<bool>,
    pub database_failover: Option<bool>,
    pub cluster_type: Option<u8>,
    pub native_cluster_type: Option<String>,
    pub required_synchronized_secondaries_to_commit: Option<Counter>,
    pub configuration_sequence: Option<Counter>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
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
    pub session_timeout_seconds: Option<Counter>,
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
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
    pub lag_seconds: Option<Counter>,
    pub last_replication_at: Option<String>,
    pub secondary_allow_connections: Option<u8>,
    pub native_secondary_allow_connections: Option<String>,
    /// Local endpoint's last committed transaction time, retaining its native offset as an instant.
    pub last_commit_at: Option<String>,
}

/// A value of the right type that can't stand in its column.
pub(super) fn misplaced(column: &str, expected: ExpectedValue) -> RefusedAnswer {
    RefusedAnswer::column(column, expected, FoundValue::OtherValue)
}

/// The first of these texts that hasn't the form of its column. The names are those of the statement.
pub(super) fn misplaced_text<'a>(
    texts: impl IntoIterator<Item = (&'static str, &'a Option<String>)>,
    expected: ExpectedValue,
    fits: impl Fn(&str) -> bool,
) -> Option<RefusedAnswer> {
    let mut texts = texts.into_iter();
    let (column, _) = texts.find(|(_, text)| text.as_deref().is_some_and(|text| !fits(text)))?;
    Some(misplaced(column, expected))
}

/// A row of a view that wasn't found can't have values. Its ID says whether it was found.
fn unfound(id: &str, found: bool, absent: bool) -> Option<RefusedAnswer> {
    (!found && !absent).then(|| RefusedAnswer::column(id, ExpectedValue::Id, FoundValue::Null))
}

impl AvailabilityGroupContext {
    pub fn is_valid(&self) -> bool {
        self.refused().is_none()
    }

    fn refused(&self) -> Option<RefusedAnswer> {
        let names = [
            ("group_name", &self.name),
            ("group_primary_replica", &self.primary_replica),
            ("group_native_primary_recovery_health", &self.native_primary_recovery_health),
            ("group_native_secondary_recovery_health", &self.native_secondary_recovery_health),
            ("group_native_synchronization_health", &self.native_synchronization_health),
            ("group_native_automated_backup_preference", &self.native_automated_backup_preference),
            ("group_native_cluster_type", &self.native_cluster_type),
        ];
        let without_state = self.primary_replica.is_none()
            && self.primary_recovery_health.is_none()
            && self.native_primary_recovery_health.is_none()
            && self.secondary_recovery_health.is_none()
            && self.native_secondary_recovery_health.is_none()
            && self.synchronization_health.is_none()
            && self.native_synchronization_health.is_none();
        let without_catalog = self.name.is_none()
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
            && self.configuration_sequence.is_none();
        unfound("group_catalog_id", self.catalog_observed || self.state_observed, false)
            .or_else(|| misplaced_text(names, ExpectedValue::Text, native_name))
            .or_else(|| unfound("group_state_id", self.state_observed, without_state))
            .or_else(|| unfound("group_catalog_id", self.catalog_observed, without_catalog))
    }
}

impl AvailabilityReplicaContext {
    pub fn is_valid(&self) -> bool {
        self.refused().is_none()
    }

    fn refused(&self) -> Option<RefusedAnswer> {
        let names = [
            ("replica_native_role", &self.native_role),
            ("replica_native_operational_state", &self.native_operational_state),
            ("replica_native_connected_state", &self.native_connected_state),
            ("replica_native_recovery_health", &self.native_recovery_health),
            ("replica_native_synchronization_health", &self.native_synchronization_health),
            ("replica_native_failover_mode", &self.native_failover_mode),
            ("replica_native_primary_role_allow_connections", &self.native_primary_role_allow_connections),
            ("replica_native_secondary_role_allow_connections", &self.native_secondary_role_allow_connections),
            ("replica_native_seeding_mode", &self.native_seeding_mode),
            ("replica_endpoint_url", &self.endpoint_url),
            ("replica_read_only_routing_url", &self.read_only_routing_url),
            ("replica_read_write_routing_url", &self.read_write_routing_url),
        ];
        let times = [
            ("replica_last_connect_error_without_offset", &self.last_connect_error_without_offset),
            ("replica_created_without_offset", &self.created_without_offset),
            ("replica_modified_without_offset", &self.modified_without_offset),
        ];
        let without_state = self.role.is_none()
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
            && self.last_connect_error_without_offset.is_none();
        let without_catalog = self.failover_mode.is_none()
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
            && self.modified_without_offset.is_none();
        unfound("replica_catalog_id", self.catalog_observed || self.state_observed, false)
            .or_else(|| misplaced_text(names, ExpectedValue::Text, native_name))
            .or_else(|| misplaced_text(times, ExpectedValue::Time, local_time))
            .or_else(|| unfound("replica_state_id", self.state_observed, without_state))
            .or_else(|| unfound("replica_catalog_id", self.catalog_observed, without_catalog))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlReplicaDatabaseProgress {
    #[serde(deserialize_with = "Option::deserialize")]
    pub is_primary: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub state: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub native_state: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub mode: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub native_mode: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub is_commit_participant: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub database_state: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub native_database_state: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub is_suspended: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub suspend_reason: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub synchronization_health: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub native_synchronization_health: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub native_suspend_reason: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub log_send_queue_kb: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub redo_queue_kb: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub log_send_rate_kb_per_second: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub redo_rate_kb_per_second: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub secondary_lag_seconds: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub filestream_send_rate_kb_per_second: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub low_water_mark_for_ghosts: Option<Counter>,
    /// Numeric(25,0) native log positions. Only last_redone_lsn/last_commit_lsn are actual LSNs;
    /// the others are padded log-block identifiers. None supports byte subtraction.
    #[serde(deserialize_with = "Option::deserialize")]
    pub recovery_lsn: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub truncation_lsn: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub last_sent_lsn: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub last_received_lsn: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub last_hardened_lsn: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub last_redone_lsn: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub end_of_log_lsn: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub last_commit_lsn: Option<String>,
    /// Native SQL Server datetime values have no recorded UTC offset.
    #[serde(deserialize_with = "Option::deserialize")]
    pub last_sent_without_offset: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub last_received_without_offset: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub last_hardened_without_offset: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub last_redone_without_offset: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub last_commit_without_offset: Option<String>,
}
impl MssqlReplicaDatabaseProgress {
    pub fn is_valid(&self) -> bool {
        self.refused().is_none()
    }

    fn refused(&self) -> Option<RefusedAnswer> {
        let names = [
            ("native_state", &self.native_state),
            ("native_mode", &self.native_mode),
            ("native_database_state", &self.native_database_state),
            ("native_synchronization_health", &self.native_synchronization_health),
            ("native_suspend_reason", &self.native_suspend_reason),
        ];
        let positions = [
            ("recovery_lsn", &self.recovery_lsn),
            ("truncation_lsn", &self.truncation_lsn),
            ("last_sent_lsn", &self.last_sent_lsn),
            ("last_received_lsn", &self.last_received_lsn),
            ("last_hardened_lsn", &self.last_hardened_lsn),
            ("last_redone_lsn", &self.last_redone_lsn),
            ("end_of_log_lsn", &self.end_of_log_lsn),
            ("last_commit_lsn", &self.last_commit_lsn),
        ];
        let times = [
            ("last_sent_without_offset", &self.last_sent_without_offset),
            ("last_received_without_offset", &self.last_received_without_offset),
            ("last_hardened_without_offset", &self.last_hardened_without_offset),
            ("last_redone_without_offset", &self.last_redone_without_offset),
            ("last_commit_without_offset", &self.last_commit_without_offset),
        ];
        misplaced_text(names, ExpectedValue::Text, native_name)
            .or_else(|| misplaced_text(positions, ExpectedValue::LogPosition, log_position))
            .or_else(|| misplaced_text(times, ExpectedValue::Time, local_time))
    }
}

pub const MSSQL_AZURE_REPLICA_STATE_SOURCE: &str = "azure-local-database-replica-state";
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlAzureReplicaState {
    pub database_id: u32,
    pub replica_id: String,
    pub is_local: bool,
    pub database_writable: bool,
    pub observed_at: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub group_id: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub group_database_id: Option<String>,
    pub progress: MssqlReplicaDatabaseProgress,
}
impl MssqlAzureReplicaState {
    pub fn is_valid(&self) -> bool {
        self.refused().is_none()
    }
    /// The first column whose value can't stand in the local state of one replica.
    pub(super) fn refused(&self) -> Option<RefusedAnswer> {
        let progress = &self.progress;
        if !crate::authority::native_id(self.database_id) {
            Some(RefusedAnswer::column("database_id", ExpectedValue::WholeNumber, FoundValue::OutOfRange))
        } else if !crate::authority::native_guid(&self.replica_id) {
            Some(misplaced("replica_id", ExpectedValue::Id))
        } else if !self.is_local {
            Some(misplaced("is_local", ExpectedValue::Flag))
        } else if !utc_time(&self.observed_at) {
            Some(misplaced("observed_at", ExpectedValue::Time))
        } else if progress.mode.is_some() {
            Some(misplaced("mode", ExpectedValue::Nothing))
        } else if progress.native_mode.is_some() {
            Some(misplaced("native_mode", ExpectedValue::Nothing))
        } else {
            let groups = [("group_id", &self.group_id), ("group_database_id", &self.group_database_id)];
            misplaced_text(groups, ExpectedValue::Id, native_guid).or_else(|| progress.refused())
        }
    }
    pub fn fits_read(&self, scope: &MssqlReplicationScope, context: &NativeReadContext) -> bool {
        self.is_valid() && self.belongs_to(scope, context)
    }
    /// Whether this is the state of the observed replica. Another one means that the owner changed, not that the
    /// row is malformed.
    pub(super) fn belongs_to(&self, scope: &MssqlReplicationScope, context: &NativeReadContext) -> bool {
        scope.is_valid_for(context)
            && self.is_local
            && self.database_id == scope.database_id
            && self.replica_id.eq_ignore_ascii_case(&scope.replica_id)
            && Some(self.database_writable) == context.database_writable
            && ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
    }
}
fn utc_time(value: &str) -> bool {
    value.len() <= 64 && canonical_time(value).is_ok()
}
fn native_name(value: &str) -> bool {
    value.len() <= 2048 && !value.chars().any(char::is_control)
}
fn log_position(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 25
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
}
pub fn local_time(value: &str) -> bool {
    use chrono::{Datelike, Timelike};
    value.len() <= 27
        && culprit_model::time::parse_local_time(value)
            .is_some_and(|at| (1753..=9999).contains(&at.year()) && at.nanosecond().is_multiple_of(100))
}

impl AvailabilityReplicaSample {
    pub fn valid_replica(group: &str, database: &str, replica: &str) -> bool {
        [group, database, replica].into_iter().all(native_guid)
    }

    fn replica_key(group: &str, database: &str, replica: &str) -> String {
        format!("ag:{group}:{database}:{replica}")
    }

    pub fn matches_replica(group: &str, database: &str, replica: &str, identity: &NativeRecordIdentity) -> bool {
        matches!(identity, NativeRecordIdentity::Replication { source, key }
            if source == AVAILABILITY_STATE_SOURCE && *key == Self::replica_key(group, database, replica))
    }

    pub(crate) fn is_valid(&self) -> bool {
        self.refused().is_none()
    }

    fn refused(&self) -> Option<RefusedAnswer> {
        let ids = [
            ("group_id", &self.group_id),
            ("group_database_id", &self.group_database_id),
            ("replica_id", &self.replica_id),
        ];
        if let Some((column, _)) = ids.into_iter().find(|(_, id)| !native_guid(id)) {
            return Some(misplaced(column, ExpectedValue::Id));
        }
        if self.database_id == Some(0) {
            return Some(RefusedAnswer::column("database_id", ExpectedValue::WholeNumber, FoundValue::OutOfRange));
        }
        let names = [("native_name", &self.native_name), ("database_name", &self.database_name)];
        misplaced_text(names, ExpectedValue::Text, native_name)
            .or_else(|| self.group.as_deref().and_then(AvailabilityGroupContext::refused))
            .or_else(|| self.replica.as_deref().and_then(AvailabilityReplicaContext::refused))
            .or_else(|| self.progress.refused())
    }
}

impl GeoReplicationSample {
    fn refused(&self) -> Option<RefusedAnswer> {
        if !native_guid(&self.link_id) {
            return Some(misplaced("link_id", ExpectedValue::Id));
        }
        // Only the primary measures these two.
        if self.role != Some(0) && self.lag_seconds.is_some() {
            return Some(misplaced("lag_seconds", ExpectedValue::Nothing));
        }
        if self.role != Some(0) && self.last_replication_at.is_some() {
            return Some(misplaced("last_replication_at", ExpectedValue::Nothing));
        }
        let names = [
            ("partner_server", &self.partner_server),
            ("partner_database", &self.partner_database),
            ("native_state", &self.native_state),
            ("native_role", &self.native_role),
            ("native_secondary_allow_connections", &self.native_secondary_allow_connections),
        ];
        let times = [("last_replication_at", &self.last_replication_at), ("last_commit_at", &self.last_commit_at)];
        misplaced_text(names, ExpectedValue::Text, native_name)
            .or_else(|| misplaced_text(times, ExpectedValue::Time, utc_time))
    }
}

/// The owned native sample, shared by ordinary scans and the explicitly selected topology reader.
#[derive(Clone, Debug, PartialEq)]
pub enum OwnedSample {
    Availability(Box<AvailabilityReplicaSample>),
    Geo(Box<GeoReplicationSample>),
    Hyperscale(Box<MssqlHyperscaleReplica>),
    AzureLocal(Box<MssqlAzureReplicaState>),
}
impl OwnedSample {
    pub fn as_sample(&self) -> Sample<'_> {
        match self {
            Self::Availability(row) => Sample::Availability(row),
            Self::Geo(row) => Sample::Geo(row),
            Self::Hyperscale(row) => Sample::Hyperscale(row),
            Self::AzureLocal(row) => Sample::AzureLocal(row),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ReplicationPoint {
    pub source: String,
    pub fact: OwnedSample,
}

#[derive(Clone, Copy)]
pub enum Sample<'a> {
    Availability(&'a AvailabilityReplicaSample),
    Geo(&'a GeoReplicationSample),
    Hyperscale(&'a MssqlHyperscaleReplica),
    AzureLocal(&'a MssqlAzureReplicaState),
}

impl Sample<'_> {
    pub fn key(self) -> String {
        match self {
            Self::AzureLocal(row) => format!("azure-local:{}:{}", row.database_id, row.replica_id.to_ascii_lowercase()),
            Self::Availability(row) => {
                AvailabilityReplicaSample::replica_key(&row.group_id, &row.group_database_id, &row.replica_id)
            }
            Self::Geo(row) => format!("geo:{}", row.link_id),
            Self::Hyperscale(row) => format!(
                "hs:{}:{}:{}",
                row.observer_replica_id.to_ascii_lowercase(),
                row.selected_database_id,
                row.replica_id.to_ascii_lowercase()
            ),
        }
    }

    pub fn is_valid(self) -> bool {
        self.refused().is_none()
    }

    /// The first column whose value can't stand in this row.
    pub(super) fn refused(self) -> Option<RefusedAnswer> {
        match self {
            Self::Availability(row) => row.refused(),
            Self::Geo(row) => row.refused(),
            Self::Hyperscale(row) => row.refused(),
            Self::AzureLocal(row) => row.refused(),
        }
    }

    /// The column in which two rows of one answer have to differ.
    pub(super) fn key_column(self) -> &'static str {
        match self {
            Self::Geo(_) => "link_id",
            Self::Availability(_) | Self::Hyperscale(_) | Self::AzureLocal(_) => "replica_id",
        }
    }

    fn selection(self) -> Selection {
        match self {
            Self::Availability(_) => Selection::AvailabilityGroup,
            Self::Geo(_) => Selection::GeoLinks,
            Self::Hyperscale(_) => Selection::Hyperscale,
            Self::AzureLocal(_) => Selection::AzureLocalState,
        }
    }

    /// An embedded scan may choose its own name for availability and geo links.
    /// A declared name can only carry the matching native record.
    pub fn accepts_source(self, source: &str) -> bool {
        match Selection::declared(source) {
            Some(declared) => declared == self.selection(),
            None => !self.requires_topology(),
        }
    }

    pub fn requires_topology(self) -> bool {
        is_topology_source(self.selection().source())
    }

    pub fn matches_topology_read(self, scope: &MssqlReplicationScope, context: &NativeReadContext) -> bool {
        match self {
            Self::Hyperscale(row) => row.fits_read(scope, context),
            Self::AzureLocal(row) => row.fits_read(scope, context),
            _ => false,
        }
    }
}

pub enum AvailabilityMovement<'a> {
    Running,
    Suspended { group: &'a str, database: &'a str, replica: &'a str, reason: Option<&'a str> },
}

impl<'a> Sample<'a> {
    pub fn availability_movement(self, source: &str) -> Option<AvailabilityMovement<'a>> {
        let Self::Availability(row) = self else { return None };
        if source != AVAILABILITY_STATE_SOURCE || row.is_local != Some(true) {
            return None;
        }
        Some(match row.progress.is_suspended? {
            true => AvailabilityMovement::Suspended {
                group: &row.group_id,
                database: &row.group_database_id,
                replica: &row.replica_id,
                reason: row.progress.native_suspend_reason.as_deref(),
            },
            false => AvailabilityMovement::Running,
        })
    }

    pub fn is_running_availability_movement(self, source: &str) -> bool {
        matches!(self.availability_movement(source), Some(AvailabilityMovement::Running))
    }
}

pub fn view_owner(source: &str) -> Option<culprit_model::EngineId> {
    Selection::declared(source).map(|_| crate::ID)
}

pub fn topology_coverage_valid(source: &culprit_model::StateSourceCoverage, has_topology_scope: bool) -> bool {
    !is_topology_source(&source.source) || (!source.complete_scope && (source.records == 0 || has_topology_scope))
}

pub(crate) fn is_topology_source(source: &str) -> bool {
    matches!(source, MSSQL_HYPERSCALE_REPLICAS_SOURCE | MSSQL_AZURE_REPLICA_STATE_SOURCE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        replication::reads::{availability_replica, fixture::availability},
        row::{Val, replace},
    };
    use culprit_model::StateSourceCoverage;

    /// What another server knows about its own copy says nothing about the one that was asked.
    #[test]
    fn only_the_local_copy_says_whether_it_stands_still() {
        let movement = |source: &str, local: i64, suspended| {
            let row = replace(&availability(), &[("is_local", Val::Int(local)), ("is_suspended", suspended)]);
            let sample = availability_replica(&row).unwrap();
            match sample.as_sample().availability_movement(source) {
                Some(AvailabilityMovement::Running) => "running",
                Some(AvailabilityMovement::Suspended { .. }) => "suspended",
                None => "unknown",
            }
        };
        assert_eq!(movement(AVAILABILITY_STATE_SOURCE, 1, Val::Int(1)), "suspended");
        assert_eq!(movement(AVAILABILITY_STATE_SOURCE, 1, Val::Int(0)), "running");
        assert_eq!(movement(AVAILABILITY_STATE_SOURCE, 1, Val::Null), "unknown");
        assert_eq!(movement(AVAILABILITY_STATE_SOURCE, 0, Val::Int(1)), "unknown");
        assert_eq!(movement(MSSQL_HYPERSCALE_REPLICAS_SOURCE, 1, Val::Int(1)), "unknown");
    }

    #[test]
    fn replicas_found_without_their_native_scope_are_never_a_complete_topology() {
        let read = |source: &str, records, complete| StateSourceCoverage::observed(source.into(), records, complete);
        let topology = MSSQL_HYPERSCALE_REPLICAS_SOURCE;
        assert!(topology_coverage_valid(&read(topology, 0, false), false));
        assert!(topology_coverage_valid(&read(topology, 2, false), true));
        assert!(!topology_coverage_valid(&read(topology, 2, false), false));
        assert!(!topology_coverage_valid(&read(topology, 0, true), true), "a topology is never complete");
        assert!(topology_coverage_valid(&read(AVAILABILITY_STATE_SOURCE, 2, true), false));
    }
}

//! Selected SQL Server Hyperscale topology and its independent original reader authority.
use crate::authority::{native_guid, native_id};
use culprit_model::{
    StateSourceCoverage,
    error::{ExpectedValue, FoundValue, RefusedAnswer},
    time::{ObservationBounds, canonical_time},
};
use culprit_protocol::{
    DatasetFields, NativeReadContext, StateSnapshotDescription, source_observation::CollectionSource,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MSSQL_HYPERSCALE_REPLICAS_SOURCE: &str = "hyperscale-replica-topology";

/// Original held-reader authority. This is never constructed from a returned topology row or a display name.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = culprit_mssql_portable::ID)]
pub struct MssqlReplicationScope {
    pub database_id: u32,
    pub replica_id: String,
}
impl MssqlReplicationScope {
    pub fn is_valid(&self) -> bool {
        native_id(self.database_id) && native_guid(&self.replica_id)
    }
    pub fn is_valid_for(&self, context: &NativeReadContext) -> bool {
        self.is_valid()
            && context.has_qualified_local_owner()
            && context.database_writable.is_some()
            && crate::replica::hyperscale_id(&context.target, &context.partition)
                .is_some_and(|id| id.eq_ignore_ascii_case(&self.replica_id))
    }

    /// Replica topology snapshots are partial views and never claim complete scope.
    pub fn validates_coverage(&self, coverage: &[StateSourceCoverage]) -> bool {
        self.is_valid()
            && coverage
                .iter()
                .all(|source| !super::samples::is_topology_source(&source.source) || !source.complete_scope)
    }

    /// Whether the capture is a read of the topology by this replica.
    pub fn fits_capture<D>(
        &self,
        source: &impl CollectionSource,
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
        database_writable: bool,
    ) -> bool {
        let (target, partition) = source.target_partition();
        matches!(snapshot.dataset, DatasetFields::Replication)
            && snapshot.is_valid()
            && self.validates_original(
                &snapshot.read_context(target, partition, Some(database_writable)),
                &snapshot.sources,
            )
    }

    pub fn validates_original(&self, context: &NativeReadContext, coverage: &[StateSourceCoverage]) -> bool {
        self.is_valid_for(context) && self.validates_coverage(coverage)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlHyperscaleReplica {
    /// Same-batch native witnesses, checked against the independent original header before publication.
    pub selected_database_id: u32,
    pub observer_replica_id: String,
    pub database_writable: bool,
    pub observed_at: String,
    pub replica_id: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub replica_server_name: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub replica_database_name: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub is_local: Option<bool>,
    /// Native 0 primary, 1 HA secondary, 2 geo-forwarder, 3 named. Other/NULL remains unknown.
    #[serde(deserialize_with = "Option::deserialize")]
    pub replica_role: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub native_role: Option<String>,
    /// Native DB/pool-local identifier of the reported replica; remote values are not this observer's DBID.
    #[serde(deserialize_with = "Option::deserialize")]
    pub local_database_id: Option<u32>,
    /// A raw HA parent edge, not inferred from a role, name, availability-group row or current catalog.
    #[serde(deserialize_with = "Option::deserialize")]
    pub parent_replica_id: Option<String>,
}
impl MssqlHyperscaleReplica {
    pub fn is_valid(&self) -> bool {
        self.refused().is_none()
    }
    /// The first column whose value can't stand in a row of this topology.
    pub(super) fn refused(&self) -> Option<RefusedAnswer> {
        use super::samples::{misplaced, misplaced_text};
        if !native_id(self.selected_database_id) {
            return Some(misplaced("selected_database_id", ExpectedValue::WholeNumber));
        }
        let ids = [("observer_replica_id", &self.observer_replica_id), ("replica_id", &self.replica_id)];
        if let Some((column, _)) = ids.into_iter().find(|(_, id)| !native_guid(id)) {
            return Some(misplaced(column, ExpectedValue::Id));
        }
        if self.observed_at.len() > 64 || canonical_time(&self.observed_at).is_err() {
            return Some(misplaced("observed_at", ExpectedValue::Time));
        }
        if self.local_database_id.is_some_and(|id| id > i32::MAX as u32) {
            let (expected, found) = (ExpectedValue::WholeNumber, FoundValue::OutOfRange);
            return Some(RefusedAnswer::column("local_database_id", expected, found));
        }
        let names = [
            ("replica_server_name", &self.replica_server_name),
            ("replica_database_name", &self.replica_database_name),
        ];
        let role = [("native_role", &self.native_role)];
        misplaced_text(names, ExpectedValue::Text, |name| native_label(name, 128))
            .or_else(|| misplaced_text(role, ExpectedValue::Text, |name| native_label(name, 256)))
            .or_else(|| self.refused_relation())
    }
    /// What the row says about its replica has to agree with whose row it is.
    fn refused_relation(&self) -> Option<RefusedAnswer> {
        use super::samples::misplaced;
        let observed = self.replica_id.eq_ignore_ascii_case(&self.observer_replica_id);
        if let Some(parent) = &self.parent_replica_id {
            if matches!(self.replica_role, Some(0 | 2 | 3)) {
                return Some(misplaced("parent_replica_id", ExpectedValue::Nothing));
            }
            if !native_guid(parent) || parent.eq_ignore_ascii_case(&self.replica_id) {
                return Some(misplaced("parent_replica_id", ExpectedValue::Id));
            }
        }
        if self.is_local.is_some_and(|local| local != observed) {
            return Some(misplaced("is_local", ExpectedValue::Flag));
        }
        let elsewhere = self.local_database_id.is_some_and(|id| id != self.selected_database_id);
        (self.is_local == Some(true) && elsewhere).then(|| misplaced("local_database_id", ExpectedValue::WholeNumber))
    }
    pub fn fits_read(&self, scope: &MssqlReplicationScope, context: &NativeReadContext) -> bool {
        self.is_valid()
            && scope.is_valid_for(context)
            && self.selected_database_id == scope.database_id
            && self.observer_replica_id.eq_ignore_ascii_case(&scope.replica_id)
            && Some(self.database_writable) == context.database_writable
            && ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
    }
}

fn native_label(value: &str, max_utf16_units: usize) -> bool {
    value.encode_utf16().count() <= max_utf16_units && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replication_scope_rejects_complete_scope_for_topology_sources() {
        let scope = MssqlReplicationScope { database_id: 5, replica_id: "11111111-2222-3333-4444-555555555555".into() };
        let partial_topology = StateSourceCoverage::observed(MSSQL_HYPERSCALE_REPLICAS_SOURCE.into(), 1, false);
        let complete_topology = StateSourceCoverage::observed(MSSQL_HYPERSCALE_REPLICAS_SOURCE.into(), 1, true);
        let complete_other = StateSourceCoverage::collected("replication_progress".into(), 1);

        assert!(scope.validates_coverage(&[partial_topology, complete_other]));
        assert!(!scope.validates_coverage(&[complete_topology]));
    }
}

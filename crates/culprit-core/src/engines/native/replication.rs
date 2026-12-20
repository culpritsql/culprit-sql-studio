//! One owner's replication view claims, interpretation and publishable fields.
use super::registry;
use crate::telemetry::ReplicationObservation;
use culprit_check_kit::replication::Details;
use culprit_model::{
    redact::ReplicaStatuses,
    replication::{NativeReplicationSample, ReplicationCondition},
};

/// The optional original supplies session fields only when explicitly selected by the owner.
pub type ReplicationDetails<'a> = (Details, Option<&'a NativeReplicationSample>);

pub(super) struct PortableReplication;
impl NativeReplication for PortableReplication {}

pub trait NativeReplication: Send + Sync {
    fn claims_view(&self, _source: &str) -> bool {
        false
    }

    fn owns_database_source(&self) -> bool {
        false
    }

    fn requires_engine_fact(&self, _source: &str) -> bool {
        false
    }

    fn topology_coverage_valid(
        &self,
        _source: &culprit_model::coverage::StateSourceCoverage,
        has_topology: bool,
    ) -> bool {
        !has_topology
    }

    fn channel(&self) -> Option<&'static culprit_check_kit::replication::ChannelTrend> {
        None
    }

    /// Optional native actions for the replication populations this owner can report.
    fn lag_advice(&self) -> culprit_checks::replica_lag::NativeAdvice {
        Default::default()
    }

    /// Owner-specific coverage limitations for a replication snapshot.
    fn coverage_limitations(&self, _sources: &[culprit_model::StateSourceCoverage]) -> Vec<String> {
        Vec::new()
    }

    /// Conditions are counted for all admitted rows, even outside the display limit.
    fn conditions(&self, _row: &ReplicationObservation) -> Vec<ReplicationCondition> {
        Vec::new()
    }

    /// Only a supported row can provide native details and an optional session reference.
    fn describe<'a>(&self, _row: &'a ReplicationObservation) -> Option<ReplicationDetails<'a>> {
        None
    }

    fn statuses(&self, _role: culprit_model::resources::ReplicaRole) -> ReplicaStatuses {
        ReplicaStatuses::default()
    }

    /// Only the registered counter schema establishes which key and native name may be shown together.
    fn declares_counter(&self, _key: &str, _native_name: &str) -> bool {
        false
    }

    fn withholds_topology_source(&self, _source: &str) -> bool {
        false
    }
}

impl dyn NativeReplication {
    pub(crate) fn for_engine(engine: &culprit_model::EngineId) -> &'static dyn NativeReplication {
        super::native_spec_for_id(engine).replication()
    }

    /// The same covered view qualifies an empty read, a retained row and its exported owner.
    pub(crate) fn view_owner(source: &str) -> culprit_model::OwnerWalkResult<Option<culprit_model::EngineId>> {
        registry::builtin()
            .claimant(|spec| spec.replication().claims_view(source))
            .map(|owner| owner.map(|entry| entry.id().clone()))
    }

    pub(crate) fn requires_native_fact(source: &str) -> bool {
        registry::builtin().entries().any(|owner| owner.spec.replication().requires_engine_fact(source))
    }

    pub(crate) fn coverage_fits_topology(
        owner: Option<&culprit_model::EngineId>,
        source: &culprit_model::coverage::StateSourceCoverage,
        has_topology: bool,
    ) -> bool {
        match owner {
            Some(engine) => <dyn super::NativeEngineSpec>::with_engine(engine, |spec| {
                spec.replication().topology_coverage_valid(source, has_topology)
            }),
            None => {
                !has_topology
                    && registry::builtin()
                        .entries()
                        .all(|owner| owner.spec.replication().topology_coverage_valid(source, false))
            }
        }
    }
}

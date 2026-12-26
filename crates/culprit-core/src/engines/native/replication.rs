//! One owner's replication view claims and interpretation.
use super::registry;
use crate::telemetry::ReplicationObservation;
use culprit_check_kit::replication::{Details, SampleConditions};
use culprit_model::replication::{NativeReplicationSample, ReplicationCondition};

/// The optional original supplies session fields only when explicitly selected by the owner.
pub type ReplicationDetails<'a> = (Details, Option<&'a NativeReplicationSample>);

impl NativeReplication for super::Portable {}

pub trait NativeReplication: Send + Sync {
    fn claims_view(&self, _source: &str) -> bool {
        false
    }

    /// Knows the properties that this engine's readers write about a sender, a slot or a channel. A shared copy hides
    /// the value of any other. An engine without an answer reads no replication through a database connection.
    fn known_property(&self) -> Option<fn(&str) -> bool> {
        None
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

    /// An engine without an answer has no such rows, or a fact of its own that knows its conditions.
    fn sample_conditions(&self) -> Option<SampleConditions> {
        None
    }

    /// Only a supported row can provide native details and an optional session reference.
    fn describe<'a>(&self, _row: &'a ReplicationObservation) -> Option<ReplicationDetails<'a>> {
        None
    }
}

impl dyn NativeReplication {
    pub(crate) fn for_engine(engine: &culprit_model::EngineId) -> &'static dyn NativeReplication {
        super::native_spec_for_id(engine).replication()
    }

    /// Conditions are counted for all admitted rows, even outside the display limit.
    pub(crate) fn conditions(&self, row: &ReplicationObservation) -> Vec<ReplicationCondition> {
        let own = row.fact.owner_sample().map(|sample| sample.conditions());
        let shown = || self.sample_conditions()?(&row.native_sample()?.0);
        own.or_else(shown).unwrap_or_default()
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
            Some(engine) => registry::builtin()
                .select(engine, |spec| spec.replication().topology_coverage_valid(source, has_topology)),
            None => {
                !has_topology
                    && registry::builtin()
                        .entries()
                        .all(|owner| owner.spec.replication().topology_coverage_valid(source, false))
            }
        }
    }
}

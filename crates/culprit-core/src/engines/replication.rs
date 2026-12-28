//! Whose replication a row shows, and what its engine says about it.

use super::own_policies::{every_engine, owner_of};
use crate::{
    facts::{EngineFact, ask},
    telemetry::{CollectionDescription, ReplicationObservation, StateSnapshotDescription},
};
use culprit_check_kit::own_policies::{ReplicationDetails, ReplicationPolicy};
#[cfg(engine_answers = "replication")]
use culprit_check_kit::own_replication::OwnReplication;
use culprit_check_kit::own_replication::ReplicationRow;
use culprit_model::coverage::StateSourceCoverage;
use culprit_model::replication::ReplicationCondition;
use culprit_model::{EngineId, OwnerWalkResult, Result};
#[cfg(engine_answers = "replication")]
use culprit_protocol::own_rows::Lends;
use culprit_protocol::{CollectionStop, NativeReadContext};

pub(crate) fn policy(engine: &EngineId) -> Option<&'static ReplicationPolicy> {
    super::own_policies(engine).replication.as_ref()
}

fn every_policy() -> impl Iterator<Item = &'static ReplicationPolicy> {
    every_engine().filter_map(|engine| engine.replication.as_ref())
}

/// The same name of a view qualifies an empty read, a retained row and its exported owner.
pub(crate) fn view_owner(source: &str) -> OwnerWalkResult<Option<EngineId>> {
    let owner = owner_of(|engine| engine.replication.as_ref().is_some_and(|own| (own.owns_view)(source)))?;
    Ok(owner.map(|engine| engine.id().clone()))
}

pub(crate) fn requires_own_fact(source: &str) -> bool {
    every_policy().any(|own| own.own_facts_only && (own.owns_view)(source))
}

pub(crate) fn coverage_fits_topology(
    owner: Option<&EngineId>,
    source: &StateSourceCoverage,
    has_topology: bool,
) -> bool {
    let fits = |own: Option<&ReplicationPolicy>| {
        own.and_then(|own| own.topology).map_or(!has_topology, |fits| fits(source, has_topology))
    };
    match owner {
        Some(engine) => fits(policy(engine)),
        None => !has_topology && every_policy().all(|own| fits(Some(own))),
    }
}

/// Conditions are counted for all admitted rows, even outside the display limit.
pub(crate) fn conditions(own: Option<&ReplicationPolicy>, row: &ReplicationObservation) -> Vec<ReplicationCondition> {
    if let Some(conditions) = row.fact.of_own_row(|own| own.conditions()) {
        return conditions;
    }
    let shown = || (own?.rows?.conditions)(&row.native_sample()?.0);
    shown().unwrap_or_default()
}

pub(crate) fn describe<'a>(
    own: Option<&ReplicationPolicy>,
    row: &'a ReplicationObservation,
) -> Option<ReplicationDetails<'a>> {
    if let Some(details) = row.fact.of_own_row(|own| own.details()) {
        return Some((details, None));
    }
    let (native, sample) = row.native_sample()?;
    (own?.rows?.describe)(&native, sample)
}

#[cfg_attr(
    not(engine_answers = "replication"),
    expect(unused_variables, reason = "Only selected engines consume these arguments.")
)]
impl EngineFact {
    /// `None` if it is no row about a replica.
    pub(crate) fn of_replication_row<T>(&self, answer: impl FnOnce(&dyn ReplicationRow) -> T) -> Option<T> {
        ask!(replication, self, |own| own.replication_row().map(|row| answer(&row)), None)
    }

    pub(crate) fn names_member_of(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> Option<bool> {
        ask!(replication, self, |own| own.names_member_of(source, snapshot), None)
    }

    pub(crate) fn names_member_at(&self, context: &NativeReadContext) -> bool {
        ask!(replication, self, |own| own.names_member_at(context), false)
    }

    /// No member of one engine's server gives another engine's row.
    pub(crate) fn was_given_by(&self, member: &Self, context: &NativeReadContext) -> bool {
        ask!(replication, self, |own| member.lend().is_some_and(|member| own.was_given_by(member, context)), false)
    }

    pub(crate) fn redact_replication_for_sharing(&mut self) -> Result<()> {
        ask!(replication, self, |own| own.redact_replication_for_sharing(), Err(CollectionStop::InvalidPage.error()))
    }
}

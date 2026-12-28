//! What the reads of a source cost its database, by the engine's own count for a session. The host keeps the record and
//! knows the read that it belongs to. Neither the record nor its summary approves a cost.
#[cfg(test)]
export_bindings!(NativeSessionReadWork,);

use crate::{
    facts::{EngineFact, ask},
    telemetry::CollectionDescription,
};
use culprit_knowledge_roster::SessionWork as Record;
use culprit_model::{EngineId, Result, error_detail::DeliveryProblem, plan::digest};
use culprit_protocol::read_metrics::{
    NativeReadSettlement, NativeWork, ReadCost,
    session_work::{HoldsSessionWork, OwnSessionWork, ReadOfSession, SessionWork},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "profile", content = "observation", rename_all = "kebab-case")]
pub enum NativeSessionReadWork {
    Engine(EngineFact),
}

impl From<Record> for NativeSessionReadWork {
    fn from(work: Record) -> Self {
        let [fact_of] = culprit_knowledge_roster::each_engine!(session_work, [EngineFact], in_union);
        Self::Engine(fact_of(work))
    }
}

/// How the one engine that counts puts its record into the host's union.
fn in_union<Own: OwnSessionWork>(_: EngineId, union: fn(Own) -> EngineFact) -> impl FnOnce(Own::Work) -> EngineFact {
    move |work| union(Own::of_session_work(work))
}

pub(super) fn only_probed_profile(
    engine: &EngineId,
    metrics: &super::ReadWorkMetrics,
    first: &culprit_protocol::ReadConnectionPhase,
    code: culprit_model::ErrorCode,
) -> bool {
    type Probe = fn(&super::ReadWorkMetrics, &culprit_protocol::ReadConnectionPhase, culprit_model::ErrorCode) -> bool;
    fn probe_of<Own>(engine: EngineId, _: fn(Own) -> EngineFact) -> (EngineId, Probe)
    where
        Own: OwnSessionWork<Work = Record>,
    {
        (engine, Own::is_empty_profile_probe::<NativeSessionReadWork>)
    }
    culprit_model::record_native_lookup();
    let engines = culprit_knowledge_roster::each_engine!(session_work, [EngineFact], probe_of);
    engines.into_iter().find(|(id, _)| id == engine).is_some_and(|(_, probe)| probe(metrics, first, code))
}

impl HoldsSessionWork<Record> for NativeSessionReadWork {
    fn session_work(&self) -> Option<&Record> {
        let Self::Engine(fact) = self;
        ask!(session_work, fact, |own| own.session_work(), None)
    }
}

impl NativeSessionReadWork {
    pub fn session_work_mut(&mut self) -> Option<&mut Record> {
        let Self::Engine(fact) = self;
        ask!(session_work, fact, |own| own.session_work_mut(), None)
    }

    /// Scheduling uses the acquisition owner, which can be a physical member
    /// behind a logical database history. Never grant a qualification from it.
    pub fn record_cost(&self, source: &CollectionDescription, cost: &mut ReadCost) {
        let Some(work) = self.session_work() else { return };
        if let Some(owner) = source.query_history().and_then(|history| history.acquisition_owner.as_deref()) {
            if owner.target == source.target {
                work.charge_to(owner, cost);
            }
        } else if let Ok(owner) = source.activity_read_context().or_else(|_| source.snapshot_read_context()) {
            work.charge_to(&owner, cost);
        }
    }

    pub fn settlement(&self) -> NativeReadSettlement {
        self.session_work().map_or(NativeReadSettlement::Unconfirmed, SessionWork::settlement)
    }

    /// Whether this work is settled and measured the read of `source`, while it ran and where it ran.
    pub fn has_settled_measurement_for(&self, source: &CollectionDescription) -> bool {
        self.is_valid() && self.session_work().is_some_and(|work| work.measures(&read_of(source)))
    }
}

impl NativeWork for NativeSessionReadWork {
    type Source = CollectionDescription;
    type Summary = <Record as SessionWork>::Summary;

    // A failed fresh acquisition may retain an explicit unavailable-accounting record without ever
    // observing a native session. Other unavailable states can follow native work and are not empty.
    fn is_unobserved_after_failed_acquisition(&self) -> bool {
        self.is_valid() && self.session_work().is_some_and(SessionWork::counted_nothing)
    }

    fn is_valid(&self) -> bool {
        self.session_work().is_some_and(SessionWork::is_sound)
            && serde_json::to_vec(self).is_ok_and(|bytes| bytes.len() <= Record::MAX_BYTES)
    }

    /// Native ownership settlement is independent of interval availability and cost qualification.
    fn is_settled(&self) -> bool {
        self.is_valid() && self.settlement() == NativeReadSettlement::Quiescent
    }

    fn has_unconfirmed_work(&self) -> bool {
        self.settlement() == NativeReadSettlement::Unconfirmed
    }

    fn summary(&self, source: Option<&CollectionDescription>) -> Result<Self::Summary> {
        if !self.is_valid() {
            return Err(DeliveryProblem::Integrity.error());
        }
        let reference = digest(&serde_json::to_vec(self).map_err(|_| DeliveryProblem::Integrity.error())?);
        let work = self.session_work().ok_or_else(|| DeliveryProblem::Integrity.error())?;
        Ok(work.summary_for(reference, source.map(read_of).as_ref()))
    }
}

fn read_of(source: &CollectionDescription) -> ReadOfSession<'_> {
    let context = source.activity_read_context().or_else(|_| source.snapshot_read_context());
    ReadOfSession {
        target: &source.target,
        partition: &source.partition,
        window: source.observation_window(),
        database_writable: context.ok().and_then(|context| context.database_writable),
    }
}

#[cfg(test)]
mod qualification {
    mod tests;
}
#[cfg(test)]
mod tests;

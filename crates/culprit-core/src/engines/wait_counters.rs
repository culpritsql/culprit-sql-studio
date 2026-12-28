//! The engines that save the exact counters of their waits, each behind the types of its own facts.
//!
//! The generated list names them. A capture of any other engine can't hold such counters.

#[cfg(engine_answers = "wait_counters")]
use crate::telemetry::NativeDataset;
use crate::{facts::EngineFact, telemetry::SnapshotDataset};
use culprit_model::{EngineId, i18n::Message};
use culprit_protocol::{
    CollectionTarget, ObservationReadContext,
    wait_semantics::{WaitCounterObservation, counters::WaitCounterRead, snapshot::WaitCounterScope},
};
#[cfg(engine_answers = "wait_counters")]
use culprit_protocol::{DatasetFields, own_rows::Lends, wait_semantics::snapshot::OwnWaitCounters};
use std::sync::LazyLock;

type Scope<'a> = Option<&'a EngineFact>;

pub(crate) struct WaitCounterEngine {
    engine: EngineId,
    /// The one kind of capture that holds them.
    pub dataset: SnapshotDataset,
    proves: fn(Scope<'_>, &WaitCounterRead<'_>) -> bool,
    /// Whether a capture of this target, with this scope, may hold the row.
    pub holds: fn(Scope<'_>, &CollectionTarget, &WaitCounterObservation) -> bool,
    limitations: fn(&EngineFact) -> Vec<Message>,
}

impl WaitCounterEngine {
    pub fn of(engine: &EngineId) -> Option<&'static Self> {
        engines().iter().find(|own| own.engine == *engine)
    }
}

/// The kinds of captures that hold such counters, of all engines.
pub(crate) fn datasets() -> &'static [SnapshotDataset] {
    static DATASETS: LazyLock<Vec<SnapshotDataset>> =
        LazyLock::new(|| engines().iter().map(|own| own.dataset).collect());
    &DATASETS
}

/// What a reader has to know about a read with this scope.
pub(crate) fn limitations(scope: &EngineFact) -> Vec<Message> {
    WaitCounterEngine::of(&scope.engine()).map(|own| (own.limitations)(scope)).unwrap_or_default()
}

/// A scope that no engine can explain proves nothing.
impl WaitCounterScope for EngineFact {
    fn accepts(scope: Option<&Self>, read: &WaitCounterRead<'_>, owner: Option<&EngineId>) -> bool {
        let native = read.context().and_then(ObservationReadContext::native);
        let recorded = native.map(|context| context.target.engine());
        let own = owner.or(recorded.as_ref()).and_then(WaitCounterEngine::of);
        own.map_or(scope.is_none(), |own| (own.proves)(scope, read))
    }
}

fn engines() -> &'static [WaitCounterEngine] {
    static ENGINES: LazyLock<Vec<WaitCounterEngine>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(wait_counters, [EngineFact], answers_of).into());
    &ENGINES
}

#[cfg(engine_answers = "wait_counters")]
fn answers_of<Own>(engine: EngineId, _: fn(Own) -> EngineFact) -> WaitCounterEngine
where
    Own: OwnWaitCounters + 'static,
    EngineFact: Lends<Own>,
    NativeDataset: From<Own::Dataset>,
{
    WaitCounterEngine {
        engine,
        dataset: DatasetFields::Native(Own::DATASET.into()),
        proves: |scope, read| own_scope::<Own>(scope).is_some_and(|scope| Own::proves(scope, read)),
        holds: |scope, target, wait| own_scope::<Own>(scope).is_some_and(|scope| Own::holds(scope, target, wait)),
        limitations: |scope| scope.lend().map(Own::limitations).unwrap_or_default(),
    }
}

/// `None` for the scope of another engine, which refuses the read. No scope at all is for the engine to judge.
#[cfg(engine_answers = "wait_counters")]
fn own_scope<Own>(scope: Scope<'_>) -> Option<Option<&Own>>
where
    EngineFact: Lends<Own>,
{
    scope.map_or(Some(None), |scope| scope.lend().map(Some))
}

#[cfg(test)]
mod tests;

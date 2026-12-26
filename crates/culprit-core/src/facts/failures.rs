//! The failures that a saved capture of an engine's log holds, bound to the read that proves them.
use super::{EngineFact, ask, native_failure_rows};
use crate::{
    Observation,
    telemetry::{CollectionDescription, DiagnosticOriginalCondition, SourceObservation, TelemetryRecord},
};
use culprit_model::{EngineId, Result};
use culprit_protocol::{CollectionTarget, own_failures::OwnFailures, source_observation::FailureAcquisition};
use std::sync::LazyLock;

/// An engine that records its failures. The generated list names them.
pub(crate) struct FailureHistory {
    engine: EngineId,
    recorded_on: fn(&CollectionTarget, &str) -> bool,
    restore: fn(&FailureAcquisition<'_>, &mut dyn Iterator<Item = &Observation>) -> Result<EngineFact>,
}

impl FailureHistory {
    pub(crate) fn for_engine(engine: &EngineId) -> Option<&'static Self> {
        static ENGINES: LazyLock<Vec<FailureHistory>> =
            LazyLock::new(|| culprit_knowledge_roster::each_engine!(failures, [EngineFact], failures_of).into());
        ENGINES.iter().find(|history| history.engine == *engine)
    }
}

fn failures_of<Own>(engine: EngineId, _: fn(Own) -> EngineFact) -> FailureHistory
where
    Own: OwnFailures + 'static,
    EngineFact: From<Own>,
    for<'a> Option<&'a Own>: From<&'a EngineFact>,
{
    FailureHistory {
        engine,
        recorded_on: Own::recorded_on,
        restore: |acquisition, rows| {
            let rows = native_failure_rows(acquisition.coverage(), rows, |fact| Option::<&Own>::from(fact)?.event())?;
            Ok(Own::of_batch(acquisition.restore(rows)?).into())
        },
    }
}

pub struct NativeFailureRead<'a> {
    history: &'static FailureHistory,
    acquisition: FailureAcquisition<'a>,
}

impl<'a> NativeFailureRead<'a> {
    /// An empty read needs the same proof.
    pub fn bind(source: &'a CollectionDescription) -> Option<Self> {
        let acquisition = SourceObservation::failure_acquisition(source)?;
        let history = FailureHistory::for_engine(acquisition.engine())?;
        (history.recorded_on)(&source.target, &source.source).then_some(Self { history, acquisition })
    }

    pub(crate) fn accepts(&self, row: &Observation) -> bool {
        row.native_failure_fact(self.acquisition.coverage()).is_some_and(|fact| {
            fact.engine() == *self.acquisition.engine()
                && ask!(failures, fact, |own| OwnFailures::event(own).is_some(), false)
        })
    }

    pub(crate) fn incident(&self, record: &TelemetryRecord) -> Option<DiagnosticOriginalCondition> {
        let TelemetryRecord::Operational(row) = record else { return None };
        row.native_failure_fact(self.acquisition.coverage())?.original_failure(self.acquisition.engine())
    }

    pub fn restore<'row>(&self, observations: impl IntoIterator<Item = &'row Observation>) -> Result<EngineFact> {
        (self.history.restore)(&self.acquisition, &mut observations.into_iter())
    }
}

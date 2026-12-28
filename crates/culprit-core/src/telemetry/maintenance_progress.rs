//! Native maintenance progress is a bounded point, not completion history, lock acquisition or resource ownership.
use super::{ActivityCaptureHeader, CollectionDescription, FocusedRequestResult, SourceObservation};
use crate::{MaintenanceProgressEntry, facts::ask};
#[cfg(engine_answers = "maintenance")]
use crate::{NativeMaintenanceCommand, NativeMaintenanceWait, facts::EngineFact};
use culprit_model::{EngineId, Result, coverage::StateSourceCoverage};
#[cfg(engine_answers = "maintenance")]
use culprit_protocol::maintenance_progress::OwnProgress;
use culprit_protocol::{
    NativeReadContext,
    maintenance_progress::{MaintenanceProgressSnapshot as Snapshot, ProgressCapture, ProgressSources},
};
use std::sync::LazyLock;

type Sources = (EngineId, &'static ProgressSources);

/// The engines that report progress, each with the views that it reads.
fn reporting() -> &'static [Sources] {
    static ENGINES: LazyLock<Vec<Sources>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(maintenance, [EngineFact], sources_of).into());
    &ENGINES
}

#[cfg(engine_answers = "maintenance")]
fn sources_of<Own: OwnProgress<NativeMaintenanceCommand, NativeMaintenanceWait>>(
    engine: EngineId,
    _: fn(Own) -> EngineFact,
) -> Sources {
    (engine, Own::SOURCES)
}

fn profile(target: &culprit_protocol::CollectionTarget) -> Option<&'static ProgressSources> {
    let owner = target.engine();
    reporting().iter().find(|(engine, _)| *engine == owner).map(|(_, sources)| *sources)
}

/// A captured route carries a source claim even when it returned no row.
pub(super) fn accepts_header(
    target: &culprit_protocol::CollectionTarget,
    route: &str,
    sources: &[StateSourceCoverage],
) -> bool {
    let [coverage] = sources else {
        return false;
    };
    profile(target).is_some_and(|owner| owner.matches_header(route, coverage))
}

/// Standalone snapshots can have opaque provider labels, including masked
/// names. Recognized native views still have to agree with their owner.
fn accepts_coverage(target: &culprit_protocol::CollectionTarget, coverage: &StateSourceCoverage) -> bool {
    let Some(owner) = profile(target) else {
        return false;
    };
    if reporting().iter().any(|(_, sources)| sources.recognizes(&coverage.source)) {
        return owner.admits(coverage);
    }
    !crate::facts::RequestWorkRules::reads(&coverage.source)
}

impl CollectionDescription {
    /// What the request does for maintenance whose chain of waits this capture read.
    pub fn maintenance_in_blocking(&self) -> Option<Result<MaintenanceProgressEntry>> {
        let SourceObservation::Activity {
            header: Some(ActivityCaptureHeader::FocusedBlocking { .. }),
            scope: Some(fact),
            ..
        } = &self.observation
        else {
            return None;
        };
        ask!(maintenance, fact, |fact| fact.entry_beside_blocking(), None)
    }
}

pub type MaintenanceProgressSnapshot = Snapshot<FocusedRequestResult, crate::Observation>;

impl ProgressCapture<crate::Observation> for FocusedRequestResult {
    fn accepts_readback(
        &self,
        context: &NativeReadContext,
        coverage: &StateSourceCoverage,
        observed: usize,
        read_complete: bool,
    ) -> bool {
        accepts_coverage(&context.target, coverage)
            && FocusedRequestResult::accepts_readback(self, context, coverage, observed, read_complete)
    }

    fn accepts_point(&self, context: &NativeReadContext, source: &str, row: &crate::Observation) -> bool {
        row.matches_request_point(context, super::SnapshotDataset::MaintenanceProgress, source, self)
    }
}

#[cfg(test)]
mod tests;

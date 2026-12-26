//! One native request's work retains event identity, scope and stage parentage, not spill time or a root cause.
#[cfg(test)]
export_bindings!(CurrentRequestWorkSnapshot,);

use super::{Deserialize, FocusedRequestResult, Serialize, SnapshotDataset, TS};
use crate::facts::RequestWorkRules;
use culprit_model::{EngineId, coverage::StateSourceCoverage};
use culprit_protocol::NativeReadContext;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub struct CurrentRequestWorkSnapshot {
    pub source: String,
    pub context: NativeReadContext,
    pub coverage: StateSourceCoverage,
    pub result: FocusedRequestResult,
    pub observations: Vec<crate::Observation>,
}

/// Whether the engine's own read of a request recorded this.
pub(super) fn accepts_receipt(
    engine: &EngineId,
    source: &str,
    sources: &[StateSourceCoverage],
    result: &FocusedRequestResult,
) -> bool {
    RequestWorkRules::of(engine).is_some_and(|rules| {
        source == rules.source()
            && matches!(sources, [coverage] if coverage.source == source)
            && result.focus.as_deref().is_none_or(|focus| rules.accepts_focus(focus))
    })
}

pub(crate) fn accepts_read(
    context: &NativeReadContext,
    coverage: &StateSourceCoverage,
    result: &FocusedRequestResult,
    rows: &[crate::Observation],
    read_complete: bool,
) -> bool {
    accepts_receipt(&context.target.engine(), &coverage.source, std::slice::from_ref(coverage), result)
        && result.accepts_readback(context, coverage, rows.len(), read_complete)
        && rows.iter().all(|row| {
            row.matches_request_point(context, SnapshotDataset::CurrentRequestWork, &coverage.source, result)
        })
}

impl CurrentRequestWorkSnapshot {
    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        self.source == self.coverage.source
            && accepts_read(&self.context, &self.coverage, &self.result, &self.observations, read_complete)
    }
}

#[cfg(test)]
pub(in crate::telemetry) mod tests;

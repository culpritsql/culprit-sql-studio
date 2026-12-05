//! Native maintenance progress is a bounded point, not completion history, lock acquisition or resource ownership.
use super::*;

mod postgres;
pub use culprit_postgres_knowledge::family::{
    maintenance_command::MaintenanceCommand, maintenance_progress::MAX_MAINTENANCE_PROGRESS_PHASE_BYTES,
};
pub use postgres::*;
mod yugabyte;
pub use yugabyte::*;

pub(crate) fn maintenance_fits_source(
    source: &CollectionDescription,
    matches_result: impl FnOnce(&NativeReadContext, &FocusedRequestResult) -> bool,
) -> bool {
    let Some((snapshot, result)) = source.observation.maintenance_progress_result() else { return false };
    result.is_valid_source(source, snapshot) && matches_result(&result.read_context(source, snapshot), result)
}

pub(super) fn maintenance_matches_result(
    valid: bool,
    engine: crate::EngineId,
    actor: &ActivityKey,
    statement: Option<&NativeIdentity>,
    observed_at: &str,
    context: &NativeReadContext,
    result: &FocusedRequestResult,
) -> bool {
    valid && engine == context.target.engine() && result.matches_point(context, actor, statement, observed_at)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MaintenanceProgressSnapshot {
    pub source: String,
    pub context: NativeReadContext,
    pub coverage: StateSourceCoverage,
    pub result: FocusedRequestResult,
    pub observations: Vec<crate::Observation>,
}

impl MaintenanceProgressSnapshot {
    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    /// Readback gaps never rewrite the original source count or membership verdict.
    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        let header = StateSnapshotDescription {
            dataset: SnapshotDataset::MaintenanceProgress,
            observed_from: self.context.observed_from.clone(),
            observed_until: self.context.observed_until.clone(),
            records: self.coverage.records,
            sources: vec![self.coverage.clone()],
        };
        valid_key(&self.source)
            && self.result.is_valid_header(&header)
            && self.result.is_valid_for(&self.context)
            && self.coverage.source == self.source
            && self.observations.len() <= self.coverage.records as usize
            && (!read_complete || self.coverage.records as usize == self.observations.len())
            && self.observations.len() <= MAX_FOCUSED_REQUEST_OBSERVATIONS
            && focused_request_coverage_fits_context(&self.context, &self.coverage)
            && self.observations.iter().all(|row| {
                row.is_valid()
                    && row.source == self.source
                    && row.scope == crate::MeasurementScope::Database
                    && row
                        .body
                        .engine_fact()
                        .is_some_and(|fact| fact.matches_maintenance_progress_snapshot(&self.context, &self.result))
            })
    }
}

#[cfg(test)]
mod tests;

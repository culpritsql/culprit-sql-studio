//! Native maintenance progress is a bounded point, not completion history, lock acquisition or resource ownership.
use super::*;

pub const MAX_MAINTENANCE_PROGRESS_PHASE_BYTES: usize = 512;

mod postgres;
pub use culprit_postgres_knowledge::family::maintenance_command::MaintenanceCommand;
pub use postgres::*;
mod yugabyte;
pub use yugabyte::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn valid_maintenance_envelope(
    observed_at: &str,
    actor: &ActivityKey,
    statement: Option<&NativeIdentity>,
    database_oid: &str,
    relation_oid: &str,
    index_oid: Option<&str>,
    has_index_reference: bool,
    phase: &str,
) -> bool {
    valid_time(observed_at)
        && actor.is_valid()
        && actor.request.is_some()
        && statement.is_none_or(NativeIdentity::is_valid)
        && oid(database_oid)
        && database_oid != "0"
        && oid(relation_oid)
        && index_oid.is_none_or(oid)
        && (index_oid.is_some() == has_index_reference)
        && !phase.is_empty()
        && phase.len() <= MAX_MAINTENANCE_PROGRESS_PHASE_BYTES
        && !phase.chars().any(char::is_control)
}

pub(super) fn maintenance_key(
    valid: bool,
    actor: &ActivityKey,
    database_oid: &str,
    relation_oid: &str,
    index_oid: &Option<String>,
    command: MaintenanceCommand,
    kind: &'static str,
) -> Result<String> {
    if !valid {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    serde_json::to_vec(&(actor, database_oid, relation_oid, index_oid, command, kind))
        .map(|bytes| digest(&bytes))
        .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))
}

pub(super) fn maintenance_fits_source(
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

pub(super) fn maintenance_relation_reference(relation_oid: &str, database_oid: &str) -> Option<NativeIdentity> {
    (relation_oid != "0").then(|| NativeIdentity::new(relation_oid).qualified("database_oid", database_oid))
}

pub(super) fn maintenance_index_reference(index_oid: Option<&str>, database_oid: &str) -> Option<NativeIdentity> {
    index_oid.filter(|oid| *oid != "0").map(|oid| NativeIdentity::new(oid).qualified("database_oid", database_oid))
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

pub(super) fn valid_time(value: &str) -> bool {
    value.len() <= 64 && canonical_time(value).is_ok()
}

pub(super) fn canonical_counter(value: &str) -> bool {
    valid_counter(value) && value.parse::<u64>().is_ok_and(|number| number.to_string() == value)
}

pub(super) fn oid(value: &str) -> bool {
    canonical_counter(value) && value.parse::<u32>().is_ok()
}

#[cfg(test)]
mod tests;

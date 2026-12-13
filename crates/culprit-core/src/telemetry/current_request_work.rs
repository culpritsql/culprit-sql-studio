//! One native request's work retains event identity, scope and stage parentage, not spill time or a root cause.
#[cfg(test)]
export_bindings!(CurrentRequestWorkSnapshot,);

use super::{
    CollectionDescription, Deserialize, FocusedRequestResult, Serialize, SnapshotDataset, StateSnapshotDescription, TS,
};
use culprit_model::EngineId;
use culprit_model::{ActivityKey, coverage::StateSourceCoverage, identity::NativeIdentity};
use culprit_protocol::request_work::RequestWorkEvidence;
use culprit_protocol::{MAX_FOCUSED_REQUEST_OBSERVATIONS, NativeReadContext};

mod mssql;
mod mysql;
mod native;
pub use mssql::{mssql_request_work_fits_source, mssql_request_work_observation};
pub use mysql::{bind_mysql_request_work, mysql_request_work_fits_source};
mod postgres;
pub use native::CurrentRequestWorkProfile;
pub use postgres::bind_postgres_copy;
pub use postgres::postgres_copy_fits_source;

pub(crate) fn request_work_fits_source(
    expected_profile: CurrentRequestWorkProfile,
    source: &CollectionDescription,
    point: &impl RequestWorkEvidence,
) -> bool {
    let Some((profile, snapshot, result)) = source.observation.current_request_work_result() else {
        return false;
    };
    expected_profile == profile
        && result.is_valid_source(source, snapshot)
        && result.matches_work(&result.read_context(source, snapshot), point)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub struct CurrentRequestWorkSnapshot {
    pub profile: CurrentRequestWorkProfile,
    pub source: String,
    pub context: NativeReadContext,
    pub coverage: StateSourceCoverage,
    pub result: FocusedRequestResult,
    pub observations: Vec<crate::Observation>,
}

impl CurrentRequestWorkProfile {
    pub(super) fn accepts_receipt(
        self,
        engine: EngineId,
        source: &str,
        header: &StateSnapshotDescription,
        result: &FocusedRequestResult,
    ) -> bool {
        engine == self.engine()
            && source == self.source()
            && header.sources.iter().all(|coverage| coverage.source == source)
            && result.focus.as_deref().is_none_or(|focus| self.accepts_focus(focus))
    }
}

impl CurrentRequestWorkSnapshot {
    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        let header = StateSnapshotDescription {
            dataset: SnapshotDataset::CurrentRequestWork,
            observed_from: self.context.observed_from.clone(),
            observed_until: self.context.observed_until.clone(),
            records: self.coverage.records,
            sources: vec![self.coverage.clone()],
        };
        self.profile.accepts_receipt(self.context.target.engine(), &self.source, &header, &self.result)
            && self.result.is_valid_header(&header)
            && self.result.accepts_read(&self.context, &self.coverage)
            && self.observations.len() <= self.coverage.records as usize
            && (!read_complete || self.coverage.records as usize == self.observations.len())
            && self.observations.len() <= MAX_FOCUSED_REQUEST_OBSERVATIONS
            && self.observations.iter().all(|row| {
                row.is_valid()
                    && row.source == self.source
                    && row.scope == culprit_model::MeasurementScope::Database
                    && row.body.engine_fact().is_some_and(|fact| {
                        fact.matches_current_request_work_snapshot(self.profile, &self.context, &self.result)
                    })
            })
    }
}

#[cfg(test)]
pub(in crate::telemetry) mod tests;

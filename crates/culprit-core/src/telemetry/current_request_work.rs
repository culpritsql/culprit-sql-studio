//! One native request's work retains event identity, scope and stage parentage, not spill time or a root cause.
#[cfg(test)]
export_bindings!(CurrentRequestWorkSnapshot,);

use super::{CollectionDescription, Deserialize, FocusedRequestResult, Serialize, TS};
use culprit_model::EngineId;
use culprit_model::{ActivityKey, coverage::StateSourceCoverage, identity::NativeIdentity};
use culprit_protocol::NativeReadContext;
use culprit_protocol::request_work::RequestWorkEvidence;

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
        sources: &[StateSourceCoverage],
        result: &FocusedRequestResult,
    ) -> bool {
        engine == self.engine()
            && source == self.source()
            && matches!(sources, [coverage] if coverage.source == source)
            && result.focus.as_deref().is_none_or(|focus| self.accepts_focus(focus))
    }

    pub(crate) fn accepts_read(
        self,
        context: &NativeReadContext,
        coverage: &StateSourceCoverage,
        result: &FocusedRequestResult,
        rows: &[crate::Observation],
        read_complete: bool,
    ) -> bool {
        self.accepts_receipt(context.target.engine(), &coverage.source, std::slice::from_ref(coverage), result)
            && result.accepts_readback(context, coverage, rows.len(), read_complete)
            && rows.iter().all(|row| {
                row.is_valid()
                    && row.source == coverage.source
                    && row.scope == culprit_model::MeasurementScope::Database
                    && row
                        .body
                        .engine_fact()
                        .is_some_and(|fact| fact.matches_current_request_work_snapshot(self, context, result))
            })
    }
}

impl CurrentRequestWorkSnapshot {
    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        self.source == self.coverage.source
            && self.profile.accepts_read(&self.context, &self.coverage, &self.result, &self.observations, read_complete)
    }
}

#[cfg(test)]
pub(in crate::telemetry) mod tests;

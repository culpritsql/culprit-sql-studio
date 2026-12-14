//! One native request's work retains event identity, scope and stage parentage, not spill time or a root cause.
#[cfg(test)]
export_bindings!(CurrentRequestWorkSnapshot,);

use super::{Deserialize, FocusedRequestResult, Serialize, TS};
use culprit_model::EngineId;
use culprit_model::{ActivityKey, coverage::StateSourceCoverage, identity::NativeIdentity};
use culprit_protocol::NativeReadContext;

mod mssql;
mod mysql;
mod native;
pub use mssql::mssql_request_work_observation;
pub use mysql::bind_mysql_request_work;
mod postgres;
pub use native::CurrentRequestWorkProfile;
pub use postgres::bind_postgres_copy;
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
            && rows.iter().all(|row| row.matches_request_point(context, &coverage.source, Some(self), result))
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

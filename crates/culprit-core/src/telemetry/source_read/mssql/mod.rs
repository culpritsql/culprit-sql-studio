use super::TelemetryRecord;
use crate::facts::native_fact;
use culprit_model::NativeQueryIdentity;
use culprit_mssql::operations::transactions::MssqlCleanupTransaction;

mod current_work;
mod database_followup;
mod execution_profile;
mod output_grant;
mod query_compilation;
mod relational_input;
mod temporary;
mod workers;

pub type CurrentExecutionPrerequisite =
    culprit_mssql::source_read::prerequisite::CurrentExecutionPrerequisite<crate::telemetry::ActivityObservation>;
pub type MssqlPrerequisite =
    culprit_mssql::source_read::prerequisite::MssqlPrerequisite<crate::telemetry::ActivityObservation>;

impl TelemetryRecord {
    pub(in crate::telemetry::source_read) fn is_compilation_candidate(&self, query: &NativeQueryIdentity) -> bool {
        let TelemetryRecord::Operational(row) = self else { return true };
        match native_fact!(&row.body, Mssql(MssqlFact::MssqlQueryCompilation)) {
            Some(point) if row.source == culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id => {
                point.identity.query_id == query.query_id
            }
            // Omit only known unrelated queries. A foreign family/source survives selection for refusal.
            _ => true,
        }
    }

    fn cleanup_boundary(&self) -> Option<&MssqlCleanupTransaction> {
        let TelemetryRecord::Operational(row) = self else { return None };
        row.cleanup_boundary()?.1.oldest_confirmed.as_deref()
    }
}

mod answers;
pub use answers::MssqlAnswer;

mod prerequisite;

mod preference;

use super::TelemetryRecord;
use culprit_model::NativeQueryIdentity;
use culprit_mssql::operations::transactions::MssqlCleanupTransaction;

mod current_work;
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
        match self {
            TelemetryRecord::Operational(crate::Observation {
                source,
                body:
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlQueryCompilation(point),
                    )),
                ..
            }) if source == crate::source_id::QUERY_COMPILATION => point.identity.query_id == query.query_id,
            // Omit only known unrelated queries. A foreign family/source survives selection for refusal.
            _ => true,
        }
    }
}

pub(in crate::telemetry::source_read) fn cleanup_attention(row: &TelemetryRecord) -> bool {
    let TelemetryRecord::Operational(crate::Observation {
        body:
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCleanupHorizon(
                horizon,
            ))),
        ..
    }) = row
    else {
        return false;
    };
    horizon.oldest_confirmed.as_deref().is_some_and(MssqlCleanupTransaction::needs_cleanup_investigation)
}

mod answers;
pub use answers::MssqlAnswer;

mod prerequisite;

mod preference;

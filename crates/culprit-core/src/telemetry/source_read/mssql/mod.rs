use super::{ObservationBody, TelemetryRecord};
use crate::Observation;
use crate::telemetry::MssqlCleanupTransaction;
use culprit_model::NativeQueryIdentity;
pub use culprit_mssql::source_read::{MssqlQuestion, SharedResourceReadScope};

mod execution_profile;
mod output_grant;
mod query_compilation;
mod relational_input;
mod temporary;
mod workers;

pub use execution_profile::{CurrentExecutionPrerequisite, CurrentExecutionProfileAnswer};
pub use output_grant::{OutputGrantRetentionAnswer, OutputGrantRetentionReport, OutputGrantRetentionStatus};
pub use query_compilation::{QueryCompilationAnswer, QueryCompilationGap, QueryCompilationSelection};
pub(super) use relational_input::{CurrentPlanPoint, current_plan_point};
pub use relational_input::{RelationalInputAnswer, RelationalInputGap, RelationalInputSelection};
pub use temporary::{TemporaryResourceAnswer, TemporaryResourceContribution, TemporaryResourceMechanism};
pub use workers::WorkerStarvationAnswer;

pub(in crate::telemetry::source_read) fn retains_query_compilation_record(
    record: &TelemetryRecord,
    query: &NativeQueryIdentity,
) -> bool {
    match record {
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
pub use prerequisite::MssqlPrerequisite;

mod preference;

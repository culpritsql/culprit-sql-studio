use super::*;
pub use culprit_mssql::source_read::MssqlQuestion;

mod execution_profile;
mod output_grant;
mod query_compilation;
mod relational_input;
mod scope;
mod temporary;
mod workers;

pub use execution_profile::*;
pub use output_grant::*;
pub use query_compilation::*;
pub use relational_input::*;
pub use scope::*;
pub use temporary::*;
pub use workers::*;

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
pub(super) use preference::order_execution_questions;

pub(super) fn primary_source_question(signal: &DiagnosticSignal) -> Option<MssqlQuestion> {
    match signal {
        DiagnosticSignal::WorkerStarvation { .. } => Some(MssqlQuestion::WorkerStarvation),
        DiagnosticSignal::ClientResultOutput { .. } => Some(MssqlQuestion::OutputGrantRetention),
        _ => None,
    }
}

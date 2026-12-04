use super::*;
source_questions!(MssqlQuestion,
    CompilationHistory => (0, Logical, Some(SnapshotDataset::Mssql(MssqlDataset::QueryCompilation)), None, false, None),
    HyperscaleLogComponents => (1, Logical, Some(SnapshotDataset::Mssql(MssqlDataset::HyperscaleLogComponents)), None, false, None),
    TemporarySpaceContributors => (2, Local, Some(SnapshotDataset::Mssql(MssqlDataset::TaskSpace)), None, true, Some(|| crate::t!("view.tempdb_question.question"))),
    WorkerStarvation => (5, LocalOrShared, Some(SnapshotDataset::Mssql(MssqlDataset::WorkerStarvation)), Some(crate::source_id::WORKER_QUEUE), true, Some(|| crate::t!("view.worker_starvation.question"))),
    RelationalInputContext => (6, Local, Some(SnapshotDataset::RetainedPlans), None, false, Some(|| crate::t!("view.relational_input_question.question"))),
    CurrentExecutionProfile => (7, Local, Some(SnapshotDataset::Mssql(MssqlDataset::CurrentExecutionProfile)), None, true, Some(|| crate::t!("view.execution_profile.question"))),
    OutputGrantRetention => (8, Local, Some(SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory)), None, true, None),
);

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
                crate::ObservationBody::EngineId(crate::facts::EngineFact::Mssql(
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
            crate::ObservationBody::EngineId(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCleanupHorizon(
                horizon,
            ))),
        ..
    }) = row
    else {
        return false;
    };
    horizon.oldest_confirmed.as_deref().is_some_and(MssqlCleanupTransaction::needs_cleanup_investigation)
}

impl MssqlQuestion {
    pub(super) fn requires_native_row(self) -> bool {
        match self {
            Self::CurrentExecutionProfile | Self::OutputGrantRetention | Self::WorkerStarvation => true,
            Self::CompilationHistory
            | Self::HyperscaleLogComponents
            | Self::TemporarySpaceContributors
            | Self::RelationalInputContext => false,
        }
    }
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

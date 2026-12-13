use super::TelemetryRecord;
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
pub use relational_input::{RelationalInputAnswer, RelationalInputGap, RelationalInputSelection};
pub use temporary::{TemporaryResourceAnswer, TemporaryResourceContribution, TemporaryResourceMechanism};
pub use workers::WorkerStarvationAnswer;

/// Validate both the canonical native record and the envelope actually supplied for this receipt.
fn original_point<'a>(
    source: &crate::telemetry::CollectionDescription,
    receipt: &culprit_protocol::DiagnosticEvidenceRef,
    row: &'a crate::telemetry::ExportedRecord,
) -> culprit_model::error::Result<&'a crate::Observation> {
    receipt.validate_canonical_record(source, &row.record)?;
    if receipt.capture != row.capture
        || receipt.batch_id != row.batch_id
        || receipt.payload_sha256 != row.payload_sha256()?
    {
        return Err(culprit_model::locate_error!(super::invalid()));
    }
    let TelemetryRecord::Operational(point) = &row.record else {
        return Err(culprit_model::locate_error!(super::invalid()));
    };
    Ok(point)
}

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

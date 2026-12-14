//! Bind the original request and authenticated reservation receipts to their native report.
use crate::telemetry::{CapturedOperationalRead, SourceReadFocus};
use culprit_model::{Result, engine_access::EngineAccess, error_detail::CollectionStop, locate_error};
use culprit_mssql::source_read::output_grant::OutputGrantRetentionAnswer;
use culprit_mssql_portable::reports::memory::OutputGrantRetentionReport;

pub fn explain(
    focus: &SourceReadFocus,
    answer: &OutputGrantRetentionAnswer,
    read: &CapturedOperationalRead,
    engine: EngineAccess,
) -> Result<OutputGrantRetentionReport> {
    let invalid = || locate_error!(CollectionStop::InvalidPage.error());
    let request = focus.output_request().ok_or_else(invalid)?;
    if read.origin.capture != answer.result
        || crate::telemetry::SourceObservation::response_scope(
            &read.description,
            focus,
            &answer.result_context,
            answer.source_state,
        )?
        .is_none()
    {
        return Err(invalid());
    }
    let coverage = read.source_coverage(&read.description.source).ok_or_else(invalid)?;
    let references = read.captured_references()?;
    let grants = references
        .iter()
        .zip(&read.observations)
        .map(|(receipt, row)| Ok((receipt, row.body.execution_grant().ok_or_else(invalid)?)))
        .collect::<Result<Vec<_>>>()?;
    answer.explain(request, coverage, read.read_complete, &grants, engine)
}

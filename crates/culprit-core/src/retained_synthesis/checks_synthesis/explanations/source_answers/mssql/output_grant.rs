//! A reservation peer can supply statement evidence, never blame for an output wait.
use super::super::{Explanation, Result, Roster, invalid};
use super::AnswerCapture;
use crate::retained_synthesis::checks_synthesis::explanations::mssql::grant_rows;
use crate::retained_synthesis::operational_reports::SingleSource;
use crate::telemetry::SourceReadFocus;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::{engine_access::EngineAccess, locate_error};
use culprit_mssql::source_read::output_grant::OutputGrantRetentionAnswer;

pub fn append(
    focus: &SourceReadFocus,
    result: &AnswerCapture<'_>,
    answer: &OutputGrantRetentionAnswer,
    roster: &Roster,
    explanation: &mut Explanation,
) -> Result<()> {
    let original = result.projection();
    // select_originals already matched the result header to the exact focus.
    let request = focus.output_request().ok_or_else(|| locate_error!(invalid()))?;
    let source = original.source();
    let coverage = SingleSource::coverage(source)?;
    let entries = CapturedRows::<crate::Observation>::verified_receipts(original)?;
    let engine = EngineAccess::admitted(roster.require(&source.target.engine())?);
    explanation.merge_followup(answer.retained_explanation(
        request,
        coverage,
        original.is_read_complete(),
        &grant_rows(&entries)?,
        engine,
    )?);
    Ok(())
}

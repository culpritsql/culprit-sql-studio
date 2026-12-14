//! A reservation peer can supply statement evidence, never blame for an output wait.
use super::super::{Explanation, Result, Roster, invalid};
use super::AnswerCapture;
use crate::retained_synthesis::checks_synthesis::explanations::mssql::{bind_grants, grant_rows};
use crate::retained_synthesis::operational_reports::SingleSource;
use crate::telemetry::SourceReadFocus;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::{engine_access::EngineAccess, locate_error};
use culprit_mssql::{request_work::memory::incident, source_read::output_grant::OutputGrantRetentionAnswer};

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
    let grants = entries
        .iter()
        .map(|(receipt, row)| Ok((receipt, row.body.execution_grant().ok_or_else(|| locate_error!(invalid()))?)))
        .collect::<Result<Vec<_>>>()?;
    let engine = EngineAccess::admitted(roster.require(&source.target.engine())?);
    let report = answer.explain(request, coverage, original.is_read_complete(), &grants, engine)?;
    let incident = incident::output_wait(report, grant_rows(original)?)?;
    explanation.merge_followup(bind_grants(original, incident)?);
    Ok(())
}

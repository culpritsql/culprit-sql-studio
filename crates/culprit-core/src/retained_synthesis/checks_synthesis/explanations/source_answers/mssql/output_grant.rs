//! A reservation peer can supply statement evidence, never blame for an output wait.
use super::super::{Explanation, Result, Roster};
use super::AnswerCapture;
use crate::retained_synthesis::checks_synthesis::explanations::mssql::{bind_grants, grant_rows};
use crate::telemetry::SourceReadFocus;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::engine_access::EngineAccess;
use culprit_mssql::{request_work::memory::incident, source_read::output_grant::OutputGrantRetentionAnswer};

pub fn append(
    focus: &SourceReadFocus,
    result: &AnswerCapture<'_>,
    answer: &OutputGrantRetentionAnswer,
    roster: &Roster,
    explanation: &mut Explanation,
) -> Result<()> {
    let original = result.projection();
    let read = CapturedRows::<crate::Observation>::reconstruct(original)?;
    let engine = EngineAccess::admitted(roster.require(&read.description.target.engine())?);
    let report = culprit_core::analysis::output_grant_retention::explain(focus, answer, &read, engine)?;
    let incident = incident::output_wait(report, grant_rows(original)?)?;
    explanation.merge_followup(bind_grants(original, incident)?);
    Ok(())
}

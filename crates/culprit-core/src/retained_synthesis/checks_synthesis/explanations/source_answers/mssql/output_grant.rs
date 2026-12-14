//! A reservation peer can supply statement evidence, never blame for an output wait.
use super::super::{Explanation, Result, Roster, invalid};
use super::AnswerCapture;
use crate::retained_synthesis::checks_synthesis::explanations::{
    mssql::{bind_grants, grant_rows},
    source,
};
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::{CollectionDescription, SourceReadFocus, TelemetryRecord};
use culprit_evidence::original_projection::references::AnswerRows;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::engine_access::EngineAccess;
use culprit_model::locate_error;
use culprit_mssql::{request_work::memory::incident, source_read::output_grant::OutputGrantRetentionAnswer};

pub(in crate::retained_synthesis::checks_synthesis::explanations::source_answers) fn verify_selection(
    answer: &OutputGrantRetentionAnswer,
    focus: &SourceReadFocus,
    source: &CollectionDescription,
    rows: &AnswerRows<'_, TelemetryRecord>,
) -> Result<()> {
    let request = focus.output_request().ok_or_else(|| locate_error!(invalid()))?;
    let snapshot = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let grants = rows
        .entries()
        .map(|(receipt, row)| {
            let point = row.record.operational().ok_or_else(|| locate_error!(invalid()))?;
            Ok((receipt, point.body.execution_grant().ok_or_else(|| locate_error!(invalid()))?))
        })
        .collect::<Result<Vec<_>>>()?;
    answer
        .verify_selection(request, snapshot.records, rows.is_complete(), &grants)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))
}

pub fn append(
    result: &AnswerCapture<'_>,
    answer: &OutputGrantRetentionAnswer,
    roster: &Roster,
    explanation: &mut Explanation,
) -> Result<()> {
    let original = result.projection();
    let read = CapturedRows::<crate::Observation>::reconstruct(original)?;
    let coverage = source(&read, &read.description.source)?;
    let engine = EngineAccess::admitted(roster.require(&read.description.target.engine())?);
    let report = culprit_core::analysis::output_grant_retention::explain(answer, &read, Some(&coverage), engine)?;
    let incident = incident::output_wait(report, grant_rows(original)?)?;
    explanation.merge_followup(bind_grants(original, incident)?);
    Ok(())
}

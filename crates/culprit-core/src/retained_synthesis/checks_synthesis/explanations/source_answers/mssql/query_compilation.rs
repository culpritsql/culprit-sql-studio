//! Retained Query Store compilation totals supply bounded per-query compiler context and limitations,
//! never a historical execution's caller, runtime inputs or a harmful plan-reuse verdict.
use super::super::{Explanation, MssqlAnswer, Result, Roster, invalid};
use crate::retained_synthesis::checks_synthesis::IncidentReferences;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::{CollectionDescription, TelemetryRecord, compilation_counter_point};
use culprit_core::analysis::compilation::CompilationEvidence;
use culprit_evidence::original_projection::references::AnswerRows;
use culprit_model::{engine_access::EngineAccess, locate_error};
use culprit_mssql::source_read::query_compilation::{QueryCompilationAnswer, QueryCompilationSelection};

impl MssqlAnswer {
    pub(in crate::retained_synthesis::checks_synthesis::explanations::source_answers) fn verify_selection(
        &self,
        source: &CollectionDescription,
        rows: &AnswerRows<'_, TelemetryRecord>,
    ) -> Result<()> {
        let Self::QueryCompilation(answer) = self else { return Err(locate_error!(invalid())) };
        let snapshot = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        let candidates = rows.entries().map(|(reference, row)| {
            let TelemetryRecord::Operational(point) = &row.record else { return Err(locate_error!(invalid())) };
            Ok((reference, compilation_counter_point(point)?))
        });
        answer
            .verify_selection(snapshot.records, rows.is_complete(), candidates)
            .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))
    }
}

pub fn append(
    originals: &IncidentReferences<'_>,
    answer: &QueryCompilationAnswer,
    roster: &Roster,
    explanation: &mut Explanation,
) -> Result<()> {
    let Some(result_original) = originals.capture(&answer.result)? else { return Ok(()) };
    let read = crate::retained_synthesis::original_projection::operational_read(result_original)?;
    let outcome = super::super::super::source(&read, crate::source_id::QUERY_COMPILATION)?;
    let context = result_original.source().snapshot_read_context()?;
    let observations = read.observations.iter().collect::<Vec<_>>();
    let engine = EngineAccess::admitted(roster.require(&context.target.engine())?);
    let report = culprit_core::analysis::compilation::explain(CompilationEvidence {
        engine,
        context: Some(&context),
        observations: &observations,
        source: Some(&outcome),
        definitions: None,
    })
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;

    if let QueryCompilationSelection::Observed { observation, .. } = &answer.selection
        && originals.resolve(observation)?.is_none()
    {
        return Ok(());
    }
    explanation.merge_followup(
        answer
            .retained_explanation(report, outcome.state)
            .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?,
    );
    Ok(())
}

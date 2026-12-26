//! Retained Query Store compilation totals supply bounded per-query compiler context and limitations,
//! never a historical execution's caller, runtime inputs or a harmful plan-reuse verdict.
use super::super::{Explanation, Result, Roster};
use super::AnswerCapture;
use crate::retained_synthesis::remap_integrity;
use culprit_core::analysis::compilation::CompilationEvidence;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::{engine_access::EngineAccess, locate_error};
use culprit_mssql::source_read::query_compilation::{QueryCompilationAnswer, QueryCompilationSelection};

pub(super) fn explain(
    result: &AnswerCapture<'_>,
    answer: &QueryCompilationAnswer,
    roster: &Roster,
) -> Result<Explanation> {
    let result_original = result.projection();
    let (outcome, observations) = CapturedRows::<crate::Observation>::verified_observations(
        result_original,
        culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id,
    )?;
    let context = result_original.source().snapshot_read_context()?;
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
        && result.position(observation)?.is_none()
    {
        return Ok(Explanation::default());
    }
    answer
        .retained_explanation(report, outcome.state)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))
}

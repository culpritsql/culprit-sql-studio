//! Exact database compilation history remains independent of runtime intervals and current compiler admission.

use crate::telemetry::NativeDataset;
use culprit_mssql::query_store::compilation::baseline::CompilationBaseline;

use crate::collected_resource_analysis::CollectedCompilationAnalysis;
use crate::retained_synthesis::collected_resources::query_store_definitions::QueryStoreDefinitionCapture;
use crate::retained_synthesis::collected_resources::*;
use culprit_core::analysis::compilation::check_definition_binding;
use culprit_evidence::original_projection::state::reports::invalid_receipt;
use culprit_model::error_detail::DeliveryProblem;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn compilation_in(
    capture: &EvidenceCapture,
    baseline: Option<&EvidenceCapture>,
    definitions: Option<&EvidenceCapture>,
    roster: &culprit_model::Roster,
) -> Result<CollectedCompilationAnalysis> {
    let companions = [baseline, definitions];
    capture.require_independent_inputs(&companions)?;
    let input = compilation_input(capture)?;
    let rows = input.rows();
    let source = input.outcome()?;
    let context = capture.source().snapshot_read_context()?;
    let definition_capture = definitions.map(QueryStoreDefinitionCapture::new).transpose()?;
    let definitions_read = definition_capture.as_ref().map(QueryStoreDefinitionCapture::evidence);
    let bound =
        check_definition_binding(Some(&context), rows, Some(&source), definitions_read).map_err(invalid_receipt)?;
    let engine = culprit_model::engine_access::EngineAccess::admitted(roster.require(&context.target.engine())?);
    let selected_baseline = baseline.map(select_baseline).transpose()?;
    for selected in std::iter::once(capture).chain(companions.into_iter().flatten()) {
        admit_selected(selected, roster)?;
    }
    let report = bound
        .qualify(engine)
        .and_then(|current| current.explain(selected_baseline.as_ref()))
        .map_err(invalid_receipt)?;
    Ok(CollectedCompilationAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        baseline_context: baseline.map(culprit_evidence::original_projection::context::from_capture),
        definition_context: definitions
            .map(|capture| Box::new(culprit_evidence::original_projection::context::from_capture(capture))),
        report,
    })
}

fn compilation_input(capture: &EvidenceCapture) -> Result<CapturedState<'_>> {
    let input =
        CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation)))?;
    if input.database()?.engine != culprit_portable_roster::engine_ids::MSSQL {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    input.bounds()?;
    Ok(input)
}

fn select_baseline(baseline: &EvidenceCapture) -> Result<CompilationBaseline> {
    let before = compilation_input(baseline)?;
    let rows = before.rows();
    let source = before.outcome()?;
    crate::telemetry::compilation_baseline_from_observations(
        &before.coverage.source,
        Some(baseline.source().snapshot_read_context()?),
        Some(source.state),
        rows,
        None,
    )
}

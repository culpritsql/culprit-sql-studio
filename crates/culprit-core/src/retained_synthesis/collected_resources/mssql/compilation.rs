//! Exact database compilation history remains independent of runtime intervals and current compiler admission.

use crate::telemetry::NativeDataset;
use culprit_mssql::query_store::compilation::baseline::CompilationBaseline;

use crate::collected_resource_analysis::CollectedCompilationAnalysis;
use crate::retained_synthesis::collected_resources::query_store_definitions::QueryStoreDefinitionCapture;
use crate::retained_synthesis::collected_resources::*;
use crate::retained_synthesis::remap_integrity;
use culprit_core::analysis::compilation::{CompilationEvidence, check_definition_binding};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn compilation_in(
    capture: &EvidenceCapture,
    baseline: Option<&EvidenceCapture>,
    definitions: Option<&EvidenceCapture>,
    roster: &culprit_model::Roster,
) -> Result<CollectedCompilationAnalysis> {
    compilation_impl(capture, baseline, definitions, roster)
}

fn compilation_impl(
    capture: &EvidenceCapture,
    baseline: Option<&EvidenceCapture>,
    definitions: Option<&EvidenceCapture>,
    roster: &culprit_model::Roster,
) -> Result<CollectedCompilationAnalysis> {
    if baseline.is_some_and(|baseline| baseline.range_id() == capture.range_id())
        || definitions.is_some_and(|definitions| {
            definitions.range_id() == capture.range_id()
                || baseline.is_some_and(|baseline| baseline.range_id() == definitions.range_id())
        })
    {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    let input =
        CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation)))?;
    if input.database()?.engine != culprit_portable_roster::engine_ids::MSSQL {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    input.bounds()?;
    let rows = input.rows();
    let source = input.outcome()?;
    let context = capture.source().snapshot_read_context()?;
    let definition_capture = definitions.map(QueryStoreDefinitionCapture::new).transpose()?;
    let definitions_read = definition_capture.as_ref().map(QueryStoreDefinitionCapture::evidence);
    let bind_error = |cause| remap_integrity(&cause, |error| locate_error!(error));
    let bound = check_definition_binding(Some(&context), rows, Some(&source), definitions_read).map_err(bind_error)?;
    let engine = culprit_model::engine_access::EngineAccess::admitted(roster.require(&context.target.engine())?);
    let evidence = CompilationEvidence {
        engine,
        context: Some(&context),
        observations: rows,
        source: Some(&source),
        definitions: definitions_read,
    };
    let qualified = bound.qualify(engine).map_err(bind_error)?;
    let selected_baseline = baseline.map(select_baseline).transpose()?;
    {
        for selected in std::iter::once(capture).chain(baseline).chain(definitions) {
            admit_selected(selected, roster)?;
        }
    }
    let mut report = qualified.explain();
    if let Some(previous) = selected_baseline {
        report.comparison = Some(
            culprit_core::analysis::compilation::compare(evidence, &previous)
                .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?,
        );
    }
    Ok(CollectedCompilationAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        baseline_context: baseline.map(culprit_evidence::original_projection::context::from_capture),
        definition_context: definitions
            .map(|capture| Box::new(culprit_evidence::original_projection::context::from_capture(capture))),
        report,
    })
}

fn select_baseline(baseline: &EvidenceCapture) -> Result<CompilationBaseline> {
    let before =
        CapturedState::new(baseline, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation)))?;
    if before.database()?.engine != culprit_portable_roster::engine_ids::MSSQL {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    before.bounds()?;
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

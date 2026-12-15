//! Optional definitions share no execution population with the original counters; every receipt stays separate.
use super::super::{EvidenceCapture, ObjectDefinitionRecord, Result, TelemetryRecord, invalid};
use crate::collected_resource_analysis::CollectedCompletedSpillAnalysis;
use culprit_core::analysis::completed_spills::{CompletedSpillEvidence, CompletedSpillRecord};
use culprit_evidence::original_projection::state::{CapturedRows, SnapshotRow};
use culprit_model::{Roster, locate_error};
use culprit_mssql::plan_cache::runtime::read::{StatementInput, cached_statement_read_id};

pub fn completed_spills(
    capture: &EvidenceCapture,
    definitions: Option<&EvidenceCapture>,
) -> Result<CollectedCompletedSpillAnalysis> {
    completed_spills_impl(capture, definitions, None)
}

pub fn completed_spills_in(
    capture: &EvidenceCapture,
    definitions: Option<&EvidenceCapture>,
    roster: &Roster,
) -> Result<CollectedCompletedSpillAnalysis> {
    completed_spills_impl(capture, definitions, Some(roster))
}

fn completed_spills_impl(
    capture: &EvidenceCapture,
    definitions: Option<&EvidenceCapture>,
    roster: Option<&Roster>,
) -> Result<CollectedCompletedSpillAnalysis> {
    capture.require_independent_inputs(&[definitions])?;
    let runtime = reopen::<crate::Observation>(capture, StatementInput::Runtime)?;
    let records =
        definitions.map(|input| reopen::<ObjectDefinitionRecord>(input, StatementInput::Definitions)).transpose()?;
    if let Some(roster) = roster {
        roster.require(&capture.source().target.engine())?;
        culprit_evidence::original_projection::admit_captures_in(std::iter::once(capture).chain(definitions), roster)?;
    }
    let report = runtime.explain(records)?;
    Ok(CollectedCompletedSpillAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        definition_context: definitions.map(culprit_evidence::original_projection::context::from_capture),
        report,
    })
}

fn reopen<'a, Point: SnapshotRow<TelemetryRecord> + 'a>(
    capture: &'a EvidenceCapture,
    role: StatementInput,
) -> Result<CompletedSpillEvidence<'a>> {
    let source = capture.source();
    let dataset = role.snapshot(source).ok_or_else(|| locate_error!(invalid()))?.snapshot.dataset;
    let (sources, rows) =
        CapturedRows::<Point>::bind_database_records(capture, dataset, CompletedSpillRecord::captured)?;
    let read_id = cached_statement_read_id(capture.capture())?;
    Ok(CompletedSpillEvidence { read_id, source, rows, sources, read_complete: capture.is_read_complete() })
}

//! Authenticated original selections own independent native cache points and their shared comparison.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedCacheEntryMemoryAnalysis;
use crate::telemetry::NativeDataset;
use culprit_evidence::original_projection::context::from_capture;
use culprit_mssql::plan_cache::memory::report::CacheEntryPopulation;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn cache_entry_memory_in(
    capture: &EvidenceCapture,
    baseline: Option<&EvidenceCapture>,
    roster: &culprit_model::Roster,
) -> Result<CollectedCacheEntryMemoryAnalysis> {
    roster.require(&capture.source().target.engine())?;
    super::super::admit_selected(capture, roster)?;
    if let Some(baseline) = baseline {
        roster.require(&baseline.source().target.engine())?;
        super::super::admit_selected(baseline, roster)?;
    }
    cache_entry_memory(capture, baseline)
}

pub fn cache_entry_memory(
    capture: &EvidenceCapture,
    baseline: Option<&EvidenceCapture>,
) -> Result<CollectedCacheEntryMemoryAnalysis> {
    capture.require_independent_inputs(&[baseline])?;
    let current = population(capture)?;
    let previous = baseline.map(population).transpose()?;
    let report = current.explain(previous.as_ref())?;
    Ok(CollectedCacheEntryMemoryAnalysis {
        context: from_capture(capture),
        baseline_context: baseline.map(from_capture),
        report,
    })
}

fn population(capture: &EvidenceCapture) -> Result<CacheEntryPopulation<'_>> {
    let input =
        CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CacheEntryMemory)))?;
    input.database()?;
    crate::analysis::cache_entry_memory::captured(
        capture.source(),
        input.rows(),
        input.outcome()?,
        capture.is_read_complete(),
    )
}

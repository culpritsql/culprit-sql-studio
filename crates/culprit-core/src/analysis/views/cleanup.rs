//! Check the saved rows about cleanup, and put what their engine says into the report.

use crate::{Observation, facts::cleanup_parts};
use culprit_check_kit::own_cleanup::{CleanupFinding, CleanupParts, MAX_CLEANUP_ROWS, invalid_cleanup};
use culprit_checks::views::cleanup::{self as portable, NativeRow};
use culprit_model::{Result, SourceOutcome, cleanup_report::CleanupReport, locate_error};

/// `sources` are the caller's exact selection for this report, including those that failed without a row.
pub fn explain(rows: &[&Observation], sources: &[SourceOutcome]) -> Result<CleanupReport> {
    if rows.len() > MAX_CLEANUP_ROWS || rows.iter().any(|row| !row.is_valid()) {
        return Err(locate_error!(invalid_cleanup()));
    }
    portable::validate_source_outcomes(sources)?;
    let coverage = portable::assess_reads(sources, [], rows.iter().copied().map(native_row));
    if !coverage.rejected.is_empty() {
        return Err(locate_error!(invalid_cleanup()));
    }
    portable::build_report(sources.to_vec(), cleanup_parts(rows, sources)?, coverage.unknown_source)
}

/// The report on evidence that its engine explained without rows of a capture.
pub(crate) fn explain_parts(parts: CleanupParts, sources: &[SourceOutcome]) -> Result<CleanupReport> {
    portable::validate_source_outcomes(sources)?;
    portable::build_report(sources.to_vec(), parts, sources.is_empty())
}

pub(crate) fn native_row(row: &Observation) -> NativeRow<'_> {
    NativeRow {
        source: row.source.as_str(),
        key: &row.key,
        empty_horizon: row.cleanup_finding() == Some(CleanupFinding::NothingHeld),
    }
}

#[cfg(test)]
mod tests;

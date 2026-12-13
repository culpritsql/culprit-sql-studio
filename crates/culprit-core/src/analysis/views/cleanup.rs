//! Bind the saved cleanup union to its native owners without assigning statement ownership.

use crate::facts::CleanupObservation;
use culprit_checks::views::cleanup::{self as portable, NativeRow, invalid};
use culprit_model::{
    Result, SourceOutcome,
    cleanup_report::{CleanupReference, CleanupReport},
    locate_error,
};
use culprit_mssql::operations::transactions::MAX_CLEANUP_OBSERVATIONS;
use culprit_postgres_knowledge::{cleanup_view, retention::RetentionSnapshot};

/// Sources passed to explain are the caller's exact selected cleanup inventory, including zero-row failures.
pub struct CleanupEvidence<'a> {
    pub retention: Option<&'a RetentionSnapshot>,
    pub native: &'a [&'a crate::Observation],
}

pub fn explain(evidence: CleanupEvidence<'_>, sources: &[SourceOutcome]) -> Result<CleanupReport> {
    if evidence.native.len() > MAX_CLEANUP_OBSERVATIONS || evidence.native.iter().any(|row| !row.is_valid()) {
        return Err(locate_error!(invalid()));
    }
    let sources = merge_sources(sources, evidence.retention);
    portable::validate_source_outcomes(&sources)?;
    let coverage = portable::assess_reads(&sources, [], evidence.native.iter().copied().map(native_row));
    if !coverage.rejected.is_empty() {
        return Err(locate_error!(invalid()));
    }
    let mut points = Vec::new();
    let mut holders = Vec::new();
    let mut metadata = None;
    for row in evidence.native {
        match row.body.cleanup_observation() {
            Some(CleanupObservation::Holder(holder)) => holders.push(holder),
            Some(CleanupObservation::Coverage(coverage)) if metadata.is_none() => metadata = Some(coverage),
            Some(CleanupObservation::Horizon(horizon)) => {
                points.push(horizon.cleanup_explanation(native_reference(row)))
            }
            Some(CleanupObservation::VersionStore(store)) => {
                points.push(store.cleanup_explanation(native_reference(row)))
            }
            _ => return Err(locate_error!(invalid())),
        }
    }
    let retained = cleanup_view::retention_details(evidence.retention, holders, metadata, &sources)?;
    portable::build_report(sources, points, retained, coverage.unknown_source)
}

pub(crate) fn merge_sources(sources: &[SourceOutcome], retention: Option<&RetentionSnapshot>) -> Vec<SourceOutcome> {
    portable::merge_source_outcomes(
        sources,
        retention
            .into_iter()
            .flat_map(|population| &population.sources)
            .map(|source| (source.source.as_str(), source.state)),
    )
}

pub(crate) fn native_row(row: &crate::Observation) -> NativeRow<'_> {
    NativeRow {
        source: row.source.as_str(),
        key: &row.key,
        empty_horizon: row.body.cleanup_observation().is_some_and(|observation| observation.is_empty_horizon()),
    }
}

fn native_reference(row: &crate::Observation) -> CleanupReference {
    CleanupReference { source: row.source.to_string(), observation_key: row.key.clone(), identity: None }
}

#[cfg(test)]
mod tests;

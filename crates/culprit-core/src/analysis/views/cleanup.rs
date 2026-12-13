//! Cleanup mechanisms retain their native populations and references without assigning SQL ownership.

use super::source_coverage;
use crate::facts::CleanupObservation;
use culprit_checks::views::cleanup::{
    self as portable, CleanupReportInput, invalid, merge_source_outcomes, validate_source_outcomes,
};
#[cfg(test)]
use culprit_model::t;
use culprit_model::{Result, locate_error};
use culprit_model::{
    cleanup_report::{CleanupExplanation, CleanupReference, CleanupReport},
    coverage::{SourceOutcome, SourceState},
};
use culprit_mssql::operations::transactions::MAX_CLEANUP_OBSERVATIONS;
use culprit_postgres_knowledge::retention::{
    MAX_RETENTION_HOLDERS, RetentionCoverage, RetentionObservation, RetentionSnapshot, RetentionSourceCoverage,
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

/// Sources passed to explain are the caller's exact selected cleanup inventory, including zero-row failures.
pub struct CleanupEvidence<'a> {
    pub retention: Option<&'a RetentionSnapshot>,
    pub native: &'a [&'a crate::Observation],
}

pub fn explain(evidence: CleanupEvidence<'_>, sources: &[SourceOutcome]) -> Result<CleanupReport> {
    let retention_sources = evidence
        .retention
        .map(|pop| pop.sources.iter().map(|s| (s.source.as_str(), s.state)).collect::<Vec<_>>())
        .unwrap_or_default();
    let sources = merge_source_outcomes(sources, retention_sources);
    let validated = validate(evidence, &sources)?;
    let mut entries = validated
        .holders
        .iter()
        .map(|row| culprit_postgres_knowledge::cleanup_view::explain(row))
        .collect::<Result<Vec<_>>>()?;
    let has_points = !validated.points.is_empty();
    entries.extend(validated.points);
    let boundaries = culprit_postgres_knowledge::cleanup_view::boundaries(
        validated.population.as_deref(),
        &sources,
        validated.metadata_complete,
        &[crate::source_id::OPEN_TRANSACTIONS, crate::source_id::CLEANUP_SLOTS, crate::source_id::CLEANUP_PREPARED],
    )?;
    let any_horizon_order_unknown =
        validated.holders.iter().any(|row| row.horizons.iter().any(|horizon| horizon.transactions_behind.is_none()));
    Ok(portable::build_report(CleanupReportInput {
        sources,
        entries,
        boundaries,
        has_points,
        has_retention: validated.has_retention,
        has_population: validated.population.is_some(),
        metadata_complete: validated.metadata_complete,
        any_horizon_order_unknown,
        unknown_source: validated.unknown_source,
    }))
}

pub(crate) fn native_source_is_consistent(source: Option<&SourceOutcome>, rows: &[&crate::Observation]) -> bool {
    if source.is_some_and(|source| {
        source.state == SourceState::Empty && rows.iter().all(|row| *row.source == *source.source)
    }) && rows
        .iter()
        .all(|row| row.body.cleanup_observation().is_some_and(|observation| observation.is_empty_horizon()))
    {
        return source_coverage::consistent_source(source, std::iter::empty());
    }
    source_coverage::consistent_source(source, rows.iter().map(|row| row.source.as_str()))
}

pub(crate) fn retention_source_is_consistent(
    source: Option<&SourceOutcome>,
    holders: &[&RetentionObservation],
) -> bool {
    source_coverage::consistent_source(source, holders.iter().map(|row| row.source.as_str()))
}

pub(crate) fn is_cleanup_source(source: &str) -> bool {
    use crate::source_id;
    [
        source_id::OPEN_TRANSACTIONS,
        source_id::PERSISTENT_VERSION_STORE,
        source_id::CLEANUP_SLOTS,
        source_id::CLEANUP_PREPARED,
        RetentionCoverage::SOURCE,
    ]
    .contains(&source)
}

struct Validated<'a> {
    holders: Vec<&'a RetentionObservation>,
    points: Vec<CleanupExplanation>,
    population: Option<Cow<'a, RetentionSnapshot>>,
    metadata_complete: bool,
    has_retention: bool,
    unknown_source: bool,
}

fn validate<'a>(evidence: CleanupEvidence<'a>, sources: &[SourceOutcome]) -> Result<Validated<'a>> {
    if evidence.native.len() > MAX_CLEANUP_OBSERVATIONS {
        return Err(locate_error!(invalid()));
    }
    let outcomes = validate_source_outcomes(sources)?;
    let mut keys = BTreeSet::new();
    let mut counts = BTreeMap::<String, usize>::new();
    let mut holders = Vec::new();
    if let Some(population) = evidence.retention {
        if !population.is_valid() {
            return Err(locate_error!(invalid()));
        }
        for holder in &population.holders {
            if !keys.insert((holder.source.clone(), holder.key()?)) {
                return Err(locate_error!(invalid()));
            }
            *counts.entry(holder.source.clone()).or_default() += 1;
            holders.push(holder);
        }
        if outcomes.contains_key(RetentionCoverage::SOURCE) {
            counts.insert(RetentionCoverage::SOURCE.into(), 1);
        }
    }
    let mut points = Vec::new();
    let mut metadata: Option<&RetentionCoverage> = None;
    for row in evidence.native {
        if !row.is_valid() || !keys.insert((row.source.to_string(), row.key.clone())) {
            return Err(locate_error!(invalid()));
        }
        *counts.entry(row.source.to_string()).or_default() += 1;
        match row.body.cleanup_observation() {
            Some(CleanupObservation::Holder(holder)) => {
                if evidence.retention.is_some() || holder.source != row.source {
                    return Err(locate_error!(invalid()));
                }
                holders.push(holder);
            }
            Some(CleanupObservation::Coverage(coverage)) => {
                if evidence.retention.is_some()
                    || row.source != RetentionCoverage::SOURCE
                    || metadata.replace(coverage).is_some()
                {
                    return Err(locate_error!(invalid()));
                }
            }
            Some(CleanupObservation::Horizon(horizon)) => {
                points.push(horizon.cleanup_explanation(native_reference(row)))
            }
            Some(CleanupObservation::VersionStore(store)) => {
                points.push(store.cleanup_explanation(native_reference(row)))
            }
            _ => return Err(locate_error!(invalid())),
        }
    }
    if holders.len() > MAX_RETENTION_HOLDERS {
        return Err(locate_error!(invalid()));
    }
    for source in sources {
        let native = evidence.native.iter().copied().filter(|row| *row.source == *source.source).collect::<Vec<_>>();
        if !native.is_empty() {
            if !native_source_is_consistent(Some(source), &native) {
                return Err(locate_error!(invalid()));
            }
        } else if evidence
            .retention
            .is_some_and(|population| population.sources.iter().any(|native| *native.source == *source.source))
        {
            let selected =
                holders.iter().copied().filter(|holder| *holder.source == *source.source).collect::<Vec<_>>();
            if !retention_source_is_consistent(Some(source), &selected) {
                return Err(locate_error!(invalid()));
            }
        }
    }
    let metadata_complete = if evidence.retention.is_some() {
        outcomes.get(RetentionCoverage::SOURCE).is_none_or(|source| source.state == SourceState::Collected)
    } else {
        outcomes.get(RetentionCoverage::SOURCE).is_some_and(|source| source.state == SourceState::Collected)
    };
    let population = if let Some(population) = evidence.retention {
        Some(Cow::Borrowed(population))
    } else if let Some(coverage) = metadata {
        if holders.iter().any(|holder| !coverage.native_sources.contains(&holder.source)) {
            return Err(locate_error!(invalid()));
        }
        let states = coverage
            .native_sources
            .iter()
            .map(|source| {
                outcomes
                    .get(source.as_str())
                    .map(|outcome| RetentionSourceCoverage { source: source.clone(), state: outcome.state })
            })
            .collect::<Option<Vec<_>>>();
        if let Some(states) = states {
            let population = RetentionSnapshot {
                holders: holders.iter().map(|row| (*row).clone()).collect(),
                sources: states,
                coverage: coverage.clone(),
            };
            if !population.is_valid() {
                return Err(locate_error!(invalid()));
            }
            Some(Cow::Owned(population))
        } else {
            None
        }
    } else {
        None
    };
    Ok(Validated {
        has_retention: evidence.retention.is_some() || metadata.is_some() || !holders.is_empty(),
        unknown_source: sources.is_empty()
            || counts.keys().any(|source| !outcomes.contains_key(source.as_str()))
            || metadata.is_some_and(|metadata| {
                metadata.native_sources.iter().any(|source| !outcomes.contains_key(source.as_str()))
            }),
        holders,
        points,
        population,
        metadata_complete,
    })
}

fn native_reference(row: &crate::Observation) -> CleanupReference {
    CleanupReference { source: row.source.to_string(), observation_key: row.key.clone(), identity: None }
}

#[cfg(test)]
mod tests;

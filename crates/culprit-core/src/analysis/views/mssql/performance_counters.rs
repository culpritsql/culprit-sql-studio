//! Bind performance-counter observations to the owner's pure counter interpreter.
use crate::telemetry::MssqlDataset;
use crate::{PerformanceCounterReport, SnapshotDraft as Snapshot, SourceOutcome, telemetry::*};
use culprit_model::{Result, locate_error, t};
use culprit_mssql::resources::performance::{
    profile_for_owner,
    report::{
        self as owner, PerformanceCounterPopulation, PerformanceCounterPresentation, captured_source_outcome, invalid,
        render_samples,
    },
};

mod recorded;
// bridge(core-cut): removed by the Core re-export sweep
pub use owner::MAX_PERFORMANCE_COUNTER_ENTRIES;
pub use recorded::{explain_database_captured, explain_recorded, unavailable};

pub enum PerformanceCounterEvidence<'a> {
    Pool {
        source: &'a CollectionDescription,
        coverage: &'a StateSourceCoverage,
        observations: &'a [&'a crate::Observation],
        read_complete: bool,
    },
    Captured {
        context: &'a NativeReadContext,
        coverage: &'a StateSourceCoverage,
        observations: &'a [&'a crate::Observation],
        read_complete: bool,
    },
    Database {
        source: &'a CollectionDescription,
        coverage: &'a StateSourceCoverage,
        observations: &'a [&'a crate::Observation],
        read_complete: bool,
    },
    Snapshot {
        engine: crate::ResolvedEngine,
        samples: &'a [&'a NativeCounterSet],
        source: Option<&'a SourceOutcome>,
    },
}

pub fn explain_snapshot_in(
    snapshot: &Snapshot,
    engine: crate::EngineAccess,
) -> Result<Option<PerformanceCounterReport>> {
    engine.require_owner(snapshot.server.engine.clone())?;
    explain_snapshot_for(snapshot, engine.resolved())
}

pub(crate) fn explain_snapshot_for(
    snapshot: &Snapshot,
    engine: crate::ResolvedEngine,
) -> Result<Option<PerformanceCounterReport>> {
    let profile = profile_for_owner(engine.spec());
    let samples = snapshot
        .pressure
        .as_ref()
        .and_then(|pressure| pressure.native.resource_counters.as_deref())
        .unwrap_or_default();
    let samples =
        samples.iter().filter(|sample| profile.is_some_and(|profile| profile.candidate(sample))).collect::<Vec<_>>();
    let source = snapshot.sources.iter().find(|source| source.source == crate::source_id::PERFORMANCE_COUNTERS);
    if samples.is_empty() && source.is_none() {
        return Ok(None);
    }
    render(engine, &samples, source, None, PerformanceCounterPopulation::SharedServer).map(Some)
}

/// Both local originals and warehouse adapters supply the same original source and native rows.
pub fn explain_source_in(
    source: &CollectionDescription,
    coverage: &StateSourceCoverage,
    observations: &[&crate::Observation],
    read_complete: bool,
    engine: crate::EngineAccess,
) -> Result<PerformanceCounterReport> {
    explain_source_with(source, coverage, observations, read_complete, engine)
}

fn explain_source_with(
    source: &CollectionDescription,
    coverage: &StateSourceCoverage,
    observations: &[&crate::Observation],
    read_complete: bool,
    engine: crate::EngineAccess,
) -> Result<PerformanceCounterReport> {
    let context = source.snapshot_read_context().map_err(|_| locate_error!(invalid()))?;
    let evidence = match source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?.dataset {
        SnapshotDataset::Mssql(MssqlDataset::DatabasePerformanceCounters) => {
            PerformanceCounterEvidence::Database { source, coverage, observations, read_complete }
        }
        SnapshotDataset::Operational
            if mssql_pool_current_authority(source)?.is_some_and(|authority| authority.native.is_some()) =>
        {
            PerformanceCounterEvidence::Pool { source, coverage, observations, read_complete }
        }
        SnapshotDataset::Operational => {
            PerformanceCounterEvidence::Captured { context: &context, coverage, observations, read_complete }
        }
        _ => return Err(locate_error!(invalid())),
    };
    explain_with(evidence, engine)
}

pub fn explain_in(
    evidence: PerformanceCounterEvidence<'_>,
    engine: crate::EngineAccess,
) -> Result<PerformanceCounterReport> {
    explain_with(evidence, engine)
}

fn explain_with(
    evidence: PerformanceCounterEvidence<'_>,
    engine: crate::EngineAccess,
) -> Result<PerformanceCounterReport> {
    let owner = match &evidence {
        PerformanceCounterEvidence::Pool { source, .. } | PerformanceCounterEvidence::Database { source, .. } => {
            source.target.engine()
        }
        PerformanceCounterEvidence::Captured { context, .. } => context.target.engine(),
        PerformanceCounterEvidence::Snapshot { engine, .. } => engine.id(),
    };
    engine.require_owner(owner)?;
    let id = engine.resolved();
    match evidence {
        PerformanceCounterEvidence::Pool { source, coverage, observations, read_complete } => {
            let Some(authority) = mssql_pool_current_authority(source)? else {
                return Err(locate_error!(invalid()));
            };
            let snapshot = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
            if authority.native.is_none()
                || !snapshot.sources.contains(coverage)
                || observations.iter().any(|row| !pool_accepts_operational(authority, snapshot, row))
            {
                return Err(locate_error!(invalid()));
            }
            let context = source.snapshot_read_context()?;
            let mut report = captured(
                &context,
                id,
                coverage,
                observations,
                read_complete,
                PerformanceCounterPopulation::SharedPool,
                Some(source),
            )?;
            report.limitations.push(t!("view.pool_operational.limit.scope"));
            Ok(report)
        }
        PerformanceCounterEvidence::Snapshot { samples, source, .. } => {
            render(id, samples, source, None, PerformanceCounterPopulation::SharedServer)
        }
        PerformanceCounterEvidence::Database { source, coverage, observations, read_complete } => {
            let context = database_performance_context(source).map_err(|_| locate_error!(invalid()))?;
            let snapshot = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
            if snapshot.sources.as_slice() != [coverage.clone()]
                || observations.iter().any(|row| !matches!(&row.body, crate::ObservationBody::CounterSet(sample) if database_performance_sample_fits_source(sample,source)))
            {
                return Err(locate_error!(invalid()));
            }
            let mut report = captured(
                &context,
                id,
                coverage,
                observations,
                read_complete,
                PerformanceCounterPopulation::SelectedDatabase,
                None,
            )?;
            let SourceObservation::Snapshot {
                header: None,
                scope:
                    Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::DatabasePerformanceCountersScope {
                        native_database,
                        ..
                    })),
                ..
            } = &source.observation
            else {
                return Err(locate_error!(invalid()));
            };
            report.native_database_id = Some(native_database.id.clone());
            report.database = Some(source.target.database().ok_or_else(|| locate_error!(invalid()))?.database.clone());
            Ok(report)
        }
        PerformanceCounterEvidence::Captured { context, coverage, observations, read_complete } => captured(
            context,
            id,
            coverage,
            observations,
            read_complete,
            PerformanceCounterPopulation::SharedServer,
            None,
        ),
    }
}

fn captured(
    context: &NativeReadContext,
    id: crate::ResolvedEngine,
    coverage: &StateSourceCoverage,
    observations: &[&crate::Observation],
    read_complete: bool,
    population: PerformanceCounterPopulation,
    original: Option<&CollectionDescription>,
) -> Result<PerformanceCounterReport> {
    let profile = profile_for_owner(id.spec()).ok_or_else(|| locate_error!(invalid()))?;
    if !context.is_valid()
        || !profile.source_is_valid(coverage)
        || observations.len() > coverage.records as usize
        || read_complete && observations.len() != coverage.records as usize
    {
        return Err(locate_error!(invalid()));
    }
    let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until)
        .ok_or_else(|| locate_error!(invalid()))?;
    let samples = observations
        .iter()
        .map(|row| {
            if !row.is_valid() || row.source != coverage.source {
                return Err(locate_error!(invalid()));
            }
            let crate::ObservationBody::CounterSet(sample) = &row.body else {
                return Err(locate_error!(invalid()));
            };
            if resource_governor_candidate(sample)
                && !original.map_or_else(
                    || MssqlResourceGovernorCounterSet::fits_context(sample, context),
                    |source| resource_governor_fits_source(sample, source),
                )
                || profile.observed_at(sample)?.is_some_and(|at| !bounds.contains(at))
                || sample.ratios.iter().any(|ratio| ratio.observed_at.as_deref().is_some_and(|at| !bounds.contains(at)))
            {
                return Err(locate_error!(invalid()));
            }
            Ok(sample.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let source = captured_source_outcome(coverage, read_complete)?;
    let mut report = render(id, &samples, Some(&source), Some(read_complete), population)?;
    report.context = Some(ObservationReadContext::Native { context: Box::new(context.clone()) });
    report.native_source = Some(coverage.clone());
    report.native_observations = Some(coverage.records);
    if !context.has_qualified_local_owner() {
        report.limitations.push(t!("view.performance_counters.limit.owner"));
    }
    Ok(report)
}

fn render(
    engine: crate::ResolvedEngine,
    samples: &[&NativeCounterSet],
    source: Option<&SourceOutcome>,
    read_complete: Option<bool>,
    population: PerformanceCounterPopulation,
) -> Result<PerformanceCounterReport> {
    let profile = profile_for_owner(engine.spec()).ok_or_else(|| locate_error!(invalid()))?;
    let presentation = render_samples(profile, samples, source, read_complete, population)?;
    let ratios = if samples.iter().any(|sample| !sample.ratios.is_empty()) {
        Some(Box::new(crate::analysis::counter_ratios::explain_borrowed(
            samples,
            source,
            read_complete.unwrap_or(false),
        )?))
    } else {
        None
    };
    Ok(into_report(presentation, ratios))
}

pub(super) fn into_report(
    presentation: PerformanceCounterPresentation,
    ratios: Option<Box<crate::CounterRatioReport>>,
) -> PerformanceCounterReport {
    PerformanceCounterReport {
        population: presentation.population,
        native_database_id: None,
        database: None,
        context: None,
        native_source: None,
        source_state: presentation.source_state,
        source_reason: presentation.source_reason,
        read_complete: presentation.read_complete,
        native_observations: None,
        observed_observations: presentation.observed_observations,
        native_counter_rows: presentation.native_counter_rows,
        observed_counter_rows: presentation.observed_counter_rows,
        presented_counter_rows: presentation.presented_counter_rows,
        entries_limited: presentation.entries_limited,
        fields_withheld: presentation.fields_withheld,
        missing_fields: presentation.missing_fields,
        title: presentation.title,
        summary: presentation.summary,
        limitations: presentation.limitations,
        entries: presentation.entries,
        ratios,
    }
}

#[cfg(test)]
mod tests;

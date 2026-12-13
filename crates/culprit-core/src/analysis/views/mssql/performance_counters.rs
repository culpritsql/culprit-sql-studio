//! Bind performance-counter observations to the owner's pure counter interpreter.

use crate::telemetry::NativeDataset;
use culprit_mssql::resources::performance::{MssqlResourceGovernorCounterSet, resource_governor_candidate};

use crate::{PerformanceCounterReport, SnapshotDraft as Snapshot, telemetry::*};
use culprit_model::coverage::SourceOutcome;
use culprit_model::{Result, locate_error};
use culprit_model::{coverage::StateSourceCoverage, native_counters::NativeCounterSet, time::ObservationBounds};
use culprit_mssql::resources::performance::{
    profile_for_owner,
    report::{
        self as owner, PerformanceCounterPopulation, PerformanceCounterPresentation, captured_source_outcome, invalid,
        render_samples,
    },
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{NativeReadContext, ObservationReadContext};

mod recorded;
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
        engine: culprit_model::ResolvedEngine,
        samples: &'a [&'a NativeCounterSet],
        source: Option<&'a SourceOutcome>,
    },
}

pub fn explain_snapshot_in(
    snapshot: &Snapshot,
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<Option<PerformanceCounterReport>> {
    engine.require_owner(snapshot.server.engine.clone())?;
    explain_snapshot_for(snapshot, engine.resolved())
}

pub(crate) fn explain_snapshot_for(
    snapshot: &Snapshot,
    engine: culprit_model::ResolvedEngine,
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
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<PerformanceCounterReport> {
    explain_source_with(source, coverage, observations, read_complete, engine)
}

fn explain_source_with(
    source: &CollectionDescription,
    coverage: &StateSourceCoverage,
    observations: &[&crate::Observation],
    read_complete: bool,
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<PerformanceCounterReport> {
    let context = source.snapshot_read_context().map_err(|_| locate_error!(invalid()))?;
    let evidence = match source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?.dataset {
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters)) => {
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
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<PerformanceCounterReport> {
    explain_with(evidence, engine)
}

fn explain_with(
    evidence: PerformanceCounterEvidence<'_>,
    engine: culprit_model::engine_access::EngineAccess,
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
            owner::append_pool_scope_limitation(&mut report.limitations);
            Ok(report)
        }
        PerformanceCounterEvidence::Snapshot { samples, source, .. } => {
            render(id, samples, source, None, PerformanceCounterPopulation::SharedServer)
        }
        PerformanceCounterEvidence::Database { source, coverage, observations, read_complete } => {
            let read = source.database_counter_read().map_err(|_| locate_error!(invalid()))?;
            if read.coverage() != coverage
                || observations
                    .iter()
                    .any(|row| !matches!(&row.body, crate::ObservationBody::CounterSet(sample) if read.accepts(sample)))
            {
                return Err(locate_error!(invalid()));
            }
            let mut report = captured(
                read.context(),
                id,
                coverage,
                observations,
                read_complete,
                PerformanceCounterPopulation::SelectedDatabase,
                None,
            )?;
            report.native_database_id = Some(read.native().id.clone());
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
    id: culprit_model::ResolvedEngine,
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
    owner::append_owner_limitation(&mut report.limitations, context.has_qualified_local_owner());
    Ok(report)
}

fn render(
    engine: culprit_model::ResolvedEngine,
    samples: &[&NativeCounterSet],
    source: Option<&SourceOutcome>,
    read_complete: Option<bool>,
    population: PerformanceCounterPopulation,
) -> Result<PerformanceCounterReport> {
    let profile = profile_for_owner(engine.spec()).ok_or_else(|| locate_error!(invalid()))?;
    let presentation = render_samples(profile, samples, source, read_complete, population)?;
    let ratios = if samples.iter().any(|sample| !sample.ratios.is_empty()) {
        Some(Box::new(culprit_mssql::resources::performance::ratios::explain(
            samples.iter().copied(),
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
    ratios: Option<Box<culprit_mssql_portable::reports::performance::CounterRatioReport>>,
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

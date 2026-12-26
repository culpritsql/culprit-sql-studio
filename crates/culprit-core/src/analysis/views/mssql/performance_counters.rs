//! Unpack snapshot and observation unions before SQL Server verifies each counter population.
use crate::SnapshotDraft as Snapshot;
use crate::telemetry::{CollectionDescription, NativeDataset, SnapshotDataset};
use culprit_model::coverage::StateSourceCoverage;
use culprit_model::engine_access::EngineAccess;
use culprit_model::native_counters::NativeCounterSet;
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::performance::report::{
    self as owner, CapturedCounters, PerformanceCounterReport, invalid,
};
use culprit_mssql::resources::{performance, pool};
use culprit_mssql_portable::capture::MssqlDataset;

mod recorded;
pub use recorded::{explain_database_captured, explain_recorded};

pub fn explain_snapshot_in(snapshot: &Snapshot, engine: EngineAccess) -> Result<Option<PerformanceCounterReport>> {
    engine.require_owner(snapshot.server.engine.clone())?;
    let samples = snapshot
        .pressure
        .as_ref()
        .and_then(|pressure| pressure.native.resource_counters.as_deref())
        .unwrap_or_default();
    owner::snapshot(engine.resolved().spec(), samples, &snapshot.sources)
}

/// Local originals and warehouse adapters retain the same source, scope and native rows.
pub fn explain_source_in(
    source: &CollectionDescription,
    coverage: &StateSourceCoverage,
    observations: &[&crate::Observation],
    read_complete: bool,
    engine: EngineAccess,
) -> Result<PerformanceCounterReport> {
    explain_read(source, coverage, observations.iter().copied(), read_complete, engine)
}

fn explain_read<'a>(
    source: &CollectionDescription,
    coverage: &StateSourceCoverage,
    observations: impl ExactSizeIterator<Item = &'a crate::Observation>,
    read_complete: bool,
    engine: EngineAccess,
) -> Result<PerformanceCounterReport> {
    engine.require_owner(source.target.engine())?;
    let context = source.snapshot_read_context().map_err(|_| locate_error!(invalid()))?;
    let snapshot = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    // A complete warehouse read may still describe a partial original source.
    if !snapshot.sources.contains(coverage) {
        return Err(locate_error!(invalid()));
    }
    let database;
    let original = match snapshot.dataset {
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters)) => {
            database = performance::recorded_read(source).map_err(|_| locate_error!(invalid()))?;
            CapturedCounters::Database(&database)
        }
        SnapshotDataset::Operational => match pool::recorded_authority(source)? {
            Some(authority) => CapturedCounters::Pool { context: &context, authority },
            None => CapturedCounters::Server(&context),
        },
        _ => return Err(locate_error!(invalid())),
    };
    original.explain(
        engine.resolved().spec(),
        coverage,
        observations.map(|row| counter_set(row, coverage)),
        read_complete,
    )
}

fn counter_set<'a>(row: &'a crate::Observation, coverage: &StateSourceCoverage) -> Result<&'a NativeCounterSet> {
    match &row.body {
        crate::ObservationBody::CounterSet(sample) if row.source == coverage.source && row.is_valid() => Ok(sample),
        _ => Err(locate_error!(invalid())),
    }
}

#[cfg(test)]
mod tests;

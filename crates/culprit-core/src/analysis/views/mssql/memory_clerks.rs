//! Bind original memory-clerk observations to the owner's pure memory-clerk interpretation.
use crate::{SnapshotDraft as Snapshot, telemetry::CapturedOperationalRead};
use culprit_model::{Result, locate_error};
use culprit_model::{
    coverage::{SourceOutcome, StateSourceCoverage},
    native_counters::NativeCounterSet,
};
use culprit_mssql::resources::memory_clerks::report::{
    self as owner, MemoryClerkReport, explain_captured_samples, explain_snapshot_samples,
};
use culprit_mssql::resources::memory_clerks::{memory_clerk_source_is_valid, owns_population};
use culprit_protocol::NativeReadContext;

/// Acquisition domains remain explicit; a saved snapshot cannot invent original read clocks or counts.
pub enum MemoryClerkEvidence<'a> {
    Captured {
        context: &'a NativeReadContext,
        coverage: &'a StateSourceCoverage,
        observations: &'a [&'a crate::Observation],
        read_complete: bool,
    },
    Snapshot {
        samples: &'a [&'a NativeCounterSet],
        source: Option<&'a SourceOutcome>,
    },
}

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<MemoryClerkReport>> {
    let samples = crate::facts::mssql::memory_clerk_samples(snapshot).collect::<Vec<_>>();
    if let Some(captured) = crate::facts::mssql::memory_clerks(snapshot) {
        if !samples.is_empty() {
            return Err(locate_error!(owner::invalid()));
        }
        return explain_captured(captured).map(Some);
    }
    let source = snapshot.sources.iter().find(|source| source.source == crate::source_id::MEMORY_CLERKS);
    if samples.is_empty() && source.is_none() {
        return Ok(None);
    }
    explain(MemoryClerkEvidence::Snapshot { samples: &samples, source }).map(Some)
}

/// Only the authenticated operational source can name the memory-clerk population.
pub fn captured_coverage(read: &CapturedOperationalRead) -> Result<&StateSourceCoverage> {
    let pool = crate::telemetry::mssql_pool_current_authority(&read.description)?;
    if !read.is_valid() || !owns_population(&read.description.target, pool) {
        return Err(locate_error!(culprit_protocol::CollectionStop::InvalidPage.error()));
    }
    read.source_coverage(crate::source_id::MEMORY_CLERKS)
        .ok_or_else(|| locate_error!(culprit_protocol::CollectionStop::InvalidPage.error()))
}

/// Interpret one original shared capture. Structural binding is separate from the input owner's authentication.
pub fn explain_captured(read: &CapturedOperationalRead) -> Result<MemoryClerkReport> {
    let coverage = captured_coverage(read)?;
    let observations = read.observations.iter().filter(|row| row.source == coverage.source).collect::<Vec<_>>();
    explain_source(&read.description, coverage, &observations, read.read_complete)
}

pub fn explain_source(
    source: &crate::telemetry::CollectionDescription,
    coverage: &StateSourceCoverage,
    observations: &[&crate::Observation],
    read_complete: bool,
) -> Result<MemoryClerkReport> {
    let pool = crate::telemetry::mssql_pool_current_authority(source)?.filter(|authority| authority.native.is_some());
    if !owns_population(&source.target, pool) {
        return Err(locate_error!(owner::invalid()));
    }
    let snapshot = source.observation.snapshot().ok_or_else(|| locate_error!(owner::invalid()))?;
    if !snapshot.sources.contains(coverage)
        || pool.is_some_and(|authority| {
            authority
                .operational_population(snapshot)
                .is_none_or(|population| observations.iter().any(|&row| !population.accepts(row)))
        })
    {
        return Err(locate_error!(owner::invalid()));
    }
    let context = source.snapshot_read_context()?;
    let mut report =
        explain(MemoryClerkEvidence::Captured { context: &context, coverage, observations, read_complete })?;
    report.limitations.extend(super::pool_operational_context::limitations(source)?);
    Ok(report)
}

pub fn explain(evidence: MemoryClerkEvidence<'_>) -> Result<MemoryClerkReport> {
    match evidence {
        MemoryClerkEvidence::Captured { context, coverage, observations, read_complete } => {
            if !context.is_valid()
                || !memory_clerk_source_is_valid(coverage)
                || observations.len() > coverage.records as usize
                || read_complete && observations.len() != coverage.records as usize
            {
                return Err(locate_error!(owner::invalid()));
            }
            let mut samples = Vec::with_capacity(observations.len());
            for observation in observations {
                if !observation.is_valid() || observation.source != coverage.source {
                    return Err(locate_error!(owner::invalid()));
                }
                let crate::ObservationBody::CounterSet(sample) = &observation.body else {
                    return Err(locate_error!(owner::invalid()));
                };
                samples.push(sample.as_ref());
            }
            explain_captured_samples(context, coverage, &samples, read_complete)
        }
        MemoryClerkEvidence::Snapshot { samples, source } => explain_snapshot_samples(samples, source),
    }
}

#[cfg(test)]
mod tests;

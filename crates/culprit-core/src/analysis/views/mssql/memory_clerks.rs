//! Bind original memory-clerk observations to the owner's pure memory-clerk interpretation.
use crate::{
    SnapshotDraft as Snapshot, SourceOutcome,
    telemetry::{
        CapturedOperationalRead, NativeCounterSet, NativeReadContext, StateSourceCoverage, memory_clerk_candidate,
        memory_clerk_source_is_valid, pool_accepts_operational,
    },
};
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::memory_clerks::report::{
    self as owner, MemoryClerkReport, explain_captured_samples, explain_snapshot_samples,
};
// bridge(core-cut): removed by the Core re-export sweep
pub use owner::MAX_MEMORY_CLERK_ENTRIES;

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
    let samples = snapshot
        .pressure
        .as_ref()
        .and_then(|pressure| pressure.native.resource_counters.as_deref())
        .unwrap_or_default();
    let samples = samples.iter().filter(|sample| memory_clerk_candidate(sample)).collect::<Vec<_>>();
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

/// Interpret one original shared capture. Structural binding is separate from the input owner's authentication.
pub fn explain_captured(read: &CapturedOperationalRead) -> Result<MemoryClerkReport> {
    let coverage = read.memory_clerk_source()?;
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
    if !matches!(&source.target, crate::telemetry::CollectionTarget::Shared(resource)
            if resource.kind == crate::telemetry::SharedResourceKind::Instance)
        && pool.is_none()
    {
        return Err(locate_error!(owner::invalid()));
    }
    let snapshot = source.observation.snapshot().ok_or_else(|| locate_error!(owner::invalid()))?;
    if !snapshot.sources.contains(coverage)
        || pool
            .is_some_and(|authority| observations.iter().any(|row| !pool_accepts_operational(authority, snapshot, row)))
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

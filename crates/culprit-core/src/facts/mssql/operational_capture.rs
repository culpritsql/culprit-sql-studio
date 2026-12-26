//! Compose one native operational capture and validate the pool's original rows against its membership.

use super::capture_binding::{CaptureBinding, require_snapshot};
use crate::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::time::SourceContinuity;
use culprit_model::{StateSourceCoverage, error::Result};
use culprit_mssql::operations::{current::OperationalFrame, reads::current::OperationalRequest};
use culprit_protocol::NativeReadContext;

/// Live rows use the same source and key rules as their replayed native facts.
pub(super) fn native_sample(source: &str, fact: super::MssqlFact) -> Result<crate::Observation> {
    crate::Observation::checked_engine_sample(source, fact.sample_key()?, fact)
}

/// Single-source native captures publish the clock and population of the same original read.
pub(super) fn scoped_snapshot(
    context: NativeReadContext,
    coverage: StateSourceCoverage,
    scope: super::MssqlFact,
) -> Result<CollectionDescription> {
    let dataset = scope.snapshot_dataset().ok_or_else(culprit_mssql::row::invalid_data)?;
    Ok(CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: coverage.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset,
                observed_from: context.observed_from,
                observed_until: context.observed_until,
                records: coverage.records,
                sources: vec![coverage],
            },
            scope,
        ),
    })
}

impl CaptureBinding for OperationalRequest {
    type Frame = OperationalFrame;
    const ENVELOPE_BYTES: Option<usize> = Some(super::STATE_RECORD_ENVELOPE_BYTES);

    fn admit(request: &CollectionRequest) -> Result<Self> {
        require_snapshot(request, SnapshotDataset::Operational)?;
        Ok(Self)
    }

    fn bind(frame: OperationalFrame, _: &CollectionRequest) -> Result<FrozenObservation> {
        bind_frame(frame)
    }
}

fn bind_frame(frame: OperationalFrame) -> Result<FrozenObservation> {
    let (source, writable) = (frame.capture_source(), frame.local_database_writable());
    let mut observations = Vec::new();
    for batch in frame.batches {
        observations.extend(super::bind_operational_batch(batch)?);
    }
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        observed_from: frame.context.observed_from,
        observed_until: frame.context.observed_until,
        records: observations.len().try_into().map_err(|_| culprit_mssql::row::invalid_data())?,
        sources: frame.sources,
    };
    let observation = match frame.pool {
        Some(authority) => {
            if !authority.matches_original(
                &frame.context.target,
                source,
                &frame.context.partition,
                &SourceContinuity::Unverified,
            ) || !authority
                .operational_population(&snapshot)
                .is_some_and(|population| population.accepts_read(&observations, true))
            {
                return Err(culprit_mssql::row::invalid_data());
            }
            SourceObservation::engine_snapshot(
                snapshot,
                super::MssqlFact::MssqlPoolCurrentScope { authority: Box::new(authority) },
            )
        }
        None => SourceObservation::snapshot_with_role(snapshot, writable),
    };
    let description = CollectionDescription {
        target: frame.context.target,
        partition: frame.context.partition,
        source: source.into(),
        observation,
        continuity: SourceContinuity::Unverified,
    };
    Ok(FrozenObservation { records: observations.into_iter().map(TelemetryRecord::Operational).collect(), description })
}

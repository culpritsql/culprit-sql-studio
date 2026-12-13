use super::super::{
    CollectedRetainedFailureAnalysis, CollectionDescription, DeliveryProblem, EvidenceCapture, EvidenceFamily,
    MemoryFailureSnapshot, Result, SnapshotDataset, StateSnapshotDescription, TelemetryRecord, invalid,
};
use crate::evidence::NativeProjection;
use crate::telemetry::NativeDataset;
use culprit_model::locate_error;
use culprit_model::{
    coverage::read_outcome,
    identity::{SharedResourceIdentity, SharedResourceKind},
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionTarget, TelemetryStream};
fn memory_failures_target(
    source: &CollectionDescription,
) -> Result<(&StateSnapshotDescription, &SharedResourceIdentity)> {
    let native = source.observation.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    if native.dataset != SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MemoryFailures))
        || native.dataset.stream() != TelemetryStream::OperationalSamples
    {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let CollectionTarget::Shared(resource) = &source.target else {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    };
    if !matches!(resource.kind, SharedResourceKind::Instance | SharedResourceKind::Pool)
        || resource.engine != culprit_portable_roster::engine_ids::MSSQL
    {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    Ok((native, resource))
}

/// Positions identify captured rows, never incidents across observations. Native offset-free event time remains
/// distinct from UTC capture and delivery clocks.
pub fn memory_failures(capture: &EvidenceCapture) -> Result<CollectedRetainedFailureAnalysis> {
    memory_failures_with(capture, None)
}

pub fn memory_failures_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedRetainedFailureAnalysis> {
    memory_failures_with(capture, Some(roster))
}

fn memory_failures_with(
    capture: &EvidenceCapture,
    roster: Option<&culprit_model::Roster>,
) -> Result<CollectedRetainedFailureAnalysis> {
    if !capture.families().contains(&EvidenceFamily::OperationalSamples) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    memory_failures_target(capture.source())?;
    let original = capture.verified_original()?;
    let report = memory_failures_from_original_with(&original, roster)?;
    Ok(CollectedRetainedFailureAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}

pub fn memory_failures_from_original(
    original: &dyn culprit_evidence::original_projection::OriginalProjection<NativeProjection>,
) -> Result<crate::RetainedFailureReport> {
    memory_failures_from_original_with(original, None)
}

fn memory_failures_from_original_with(
    original: &dyn culprit_evidence::original_projection::OriginalProjection<NativeProjection>,
    roster: Option<&culprit_model::Roster>,
) -> Result<crate::RetainedFailureReport> {
    let source = original.source();
    let (native, resource) = memory_failures_target(source)?;
    if !original.selected_streams().any(|stream| stream == TelemetryStream::OperationalSamples) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    if !source.target.is_valid() || !native.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let [coverage] = native.sources.as_slice() else {
        return Err(locate_error!(invalid()));
    };
    let mut observations = Vec::new();
    for record in original.records() {
        let TelemetryRecord::Operational(observation) = &record.row().record else {
            return Err(locate_error!(invalid()));
        };
        if !observation.is_valid() || !native.sources.iter().any(|entry| entry.source == observation.source) {
            return Err(locate_error!(invalid()));
        }
        if observation.source != coverage.source {
            continue;
        }
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlOutOfMemory(
            failure,
        ))) = &observation.body
        else {
            return Err(locate_error!(invalid()));
        };
        observations.push(failure.as_ref().clone());
    }
    observations.sort_by_key(|observation| observation.position);
    let source_outcome = read_outcome(coverage, observations.len(), original.is_read_complete())?;
    if let Some(roster) = roster {
        culprit_evidence::original_projection::admit_records_in(
            source,
            original.records().iter().map(|record| record.row()),
            roster,
        )?;
    }
    let mut report = culprit_core::analysis::memory_failures::explain(
        &MemoryFailureSnapshot {
            source: coverage.source.clone(),
            observed_from: native.observed_from.clone(),
            observed_until: native.observed_until.clone(),
            scope: source.target.measurement_scope(),
            resource: Some(resource.clone()),
            observations,
        },
        Some(&source_outcome),
    )?;
    report.qualify_incident_input(source);
    Ok(report)
}

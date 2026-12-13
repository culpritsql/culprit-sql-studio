//! Preserve the authenticated failure buffer and its native row positions. A source
//! gap and an incomplete warehouse read both qualify the report without erasing rows.
use super::{
    CapturedState, DeliveryProblem, EvidenceCapture, EvidenceFamily, NativeProjection, OriginalProjection, Result,
    Roster, SnapshotDataset, invalid, remap_integrity,
};
use crate::{
    RetainedFailureReport,
    collected_resource_analysis::CollectedRetainedFailureAnalysis,
    facts::{EngineFact, MssqlFact, native_failure_rows},
    telemetry::{CollectionDescription, NativeDataset},
};
use culprit_evidence::original_projection::{admit_records_in, validate_native_records};
use culprit_model::{SharedResourceIdentity, SharedResourceKind, locate_error};
use culprit_mssql::memory_failures::MemoryFailureSnapshot;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionTarget, TelemetryStream};

pub fn memory_failures(capture: &EvidenceCapture) -> Result<CollectedRetainedFailureAnalysis> {
    Buffer::memory(capture.source())?.collected(capture, None)
}

pub fn memory_failures_in(capture: &EvidenceCapture, roster: &Roster) -> Result<CollectedRetainedFailureAnalysis> {
    Buffer::memory(capture.source())?.collected(capture, Some(roster))
}

pub fn memory_failures_from_original(
    original: &dyn OriginalProjection<NativeProjection>,
) -> Result<RetainedFailureReport> {
    Buffer::memory(original.source())?.replay(original, None)
}

pub fn native_failures(capture: &EvidenceCapture) -> Result<CollectedRetainedFailureAnalysis> {
    Buffer::events(capture.source())?.collected(capture, None)
}

pub fn native_failures_in(capture: &EvidenceCapture, roster: &Roster) -> Result<CollectedRetainedFailureAnalysis> {
    Buffer::events(capture.source())?.collected(capture, Some(roster))
}

pub fn native_failures_from_original(
    original: &dyn OriginalProjection<NativeProjection>,
) -> Result<RetainedFailureReport> {
    Buffer::events(original.source())?.replay(original, None)
}

fn unsupported() -> culprit_model::Error {
    DeliveryProblem::UnsupportedSchema.error()
}

enum Buffer<'a> {
    Memory(&'a SharedResourceIdentity),
    Events(Option<&'a SharedResourceIdentity>),
}

impl<'a> Buffer<'a> {
    fn memory(source: &'a CollectionDescription) -> Result<Self> {
        let native = source.observation.snapshot().ok_or_else(unsupported)?;
        if native.dataset != SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MemoryFailures)) {
            return Err(unsupported());
        }
        MemoryFailureSnapshot::retained_resource(&source.target).map(Self::Memory).ok_or_else(unsupported)
    }

    fn events(source: &'a CollectionDescription) -> Result<Self> {
        let native = source.observation.snapshot().ok_or_else(unsupported)?;
        if native.dataset != SnapshotDataset::NativeFailures {
            return Err(unsupported());
        }
        match &source.target {
            CollectionTarget::Shared(resource) if resource.kind == SharedResourceKind::Instance => {
                Ok(Self::Events(Some(resource)))
            }
            CollectionTarget::Database(database)
                if culprit_mssql::native_failures::extended_events::owns_database_events(database, &source.source) =>
            {
                Ok(Self::Events(None))
            }
            _ => Err(unsupported()),
        }
    }

    fn collected(self, capture: &EvidenceCapture, roster: Option<&Roster>) -> Result<CollectedRetainedFailureAnalysis> {
        if !capture.families().contains(&EvidenceFamily::OperationalSamples) {
            return Err(unsupported());
        }
        let report = self.replay(&capture.verified_original()?, roster)?;
        Ok(CollectedRetainedFailureAnalysis {
            context: culprit_evidence::original_projection::context::from_capture(capture),
            report,
        })
    }

    fn replay(
        self,
        original: &dyn OriginalProjection<NativeProjection>,
        roster: Option<&Roster>,
    ) -> Result<RetainedFailureReport> {
        let source = original.source();
        let native = source.observation.snapshot().ok_or_else(unsupported)?;
        if native.dataset.stream() != TelemetryStream::OperationalSamples {
            return Err(unsupported());
        }
        let [input]: [CapturedState<'_>; 1] =
            CapturedState::from_original(original)?.try_into().map_err(|_| locate_error!(invalid()))?;
        let outcome = input.outcome()?;
        let rows = || original.records().iter().map(|record| record.row());
        validate_native_records(source, rows())?;
        if let Some(roster) = roster {
            admit_records_in(source, rows(), roster)?;
        }
        let name = input.coverage.source.clone();
        let start = native.observed_from.clone();
        let end = native.observed_until.clone();
        let rows = input.into_rows();
        let mut report = match self {
            Self::Memory(resource) => {
                let failures = native_failure_rows(rows, |fact| {
                    let EngineFact::Mssql(MssqlFact::MssqlOutOfMemory(row)) = fact else { return None };
                    Some(row.as_ref())
                })?;
                let snapshot = MemoryFailureSnapshot::from_observations(name, start, end, resource.clone(), failures)
                    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
                crate::analysis::memory_failures::explain(&snapshot, Some(&outcome))?
            }
            Self::Events(resource) => {
                let evidence = EngineFact::native_failures_from_observations(
                    source.target.engine(),
                    name,
                    start,
                    end,
                    resource.cloned(),
                    rows,
                )
                .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
                crate::analysis::native_failures::explain(&evidence, Some(&outcome))?
            }
        };
        report.qualify_incident_input(crate::telemetry::diagnostic_original_input_qualification(Some(source)));
        Ok(report)
    }
}

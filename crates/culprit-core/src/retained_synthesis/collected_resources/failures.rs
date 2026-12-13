//! Preserve the authenticated failure buffer and its native row positions. A source
//! gap and an incomplete warehouse read both qualify the report without erasing rows.
use super::{
    CapturedState, DeliveryProblem, EvidenceCapture, EvidenceFamily, NativeProjection, OriginalProjection, Result,
    Roster, SnapshotDataset, invalid, mssql::memory_failures::MemoryBuffer, remap_integrity,
};
use crate::{
    RetainedFailureReport, collected_resource_analysis::CollectedRetainedFailureAnalysis, facts::EngineFact,
    telemetry::CollectionDescription,
};
use culprit_evidence::original_projection::{admit_records_in, validate_native_records};
use culprit_model::{SharedResourceIdentity, SharedResourceKind, locate_error};
use culprit_protocol::CollectionTarget;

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
    Memory(MemoryBuffer<'a>),
    Events(Option<&'a SharedResourceIdentity>),
}

impl<'a> Buffer<'a> {
    fn memory(source: &'a CollectionDescription) -> Result<Self> {
        MemoryBuffer::bind(source).map(Self::Memory).ok_or_else(unsupported)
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
        let [input]: [CapturedState<'_>; 1] =
            CapturedState::from_original(original)?.try_into().map_err(|_| locate_error!(invalid()))?;
        let outcome = input.outcome()?;
        let rows = || original.records().iter().map(|record| record.row());
        validate_native_records(source, rows())?;
        if let Some(roster) = roster {
            admit_records_in(source, rows(), roster)?;
        }
        let qualification = crate::telemetry::diagnostic_original_input_qualification(Some(source));
        match self {
            Self::Memory(buffer) => {
                let snapshot = buffer.replay(input)?;
                culprit_mssql::memory_failures::explain(&snapshot, Some(&outcome), qualification)
            }
            Self::Events(resource) => {
                let evidence = EngineFact::native_failures_from_observations(
                    source.target.engine(),
                    input.coverage.source.clone(),
                    native.observed_from.clone(),
                    native.observed_until.clone(),
                    resource.cloned(),
                    input.into_rows(),
                )
                .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
                crate::analysis::native_failures::explain_qualified(&evidence, Some(&outcome), qualification)
            }
        }
    }
}

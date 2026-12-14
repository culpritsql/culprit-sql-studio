//! Preserve the authenticated failure buffer and its native row positions. A source
//! gap and an incomplete warehouse read both qualify the report without erasing rows.
use super::{
    CapturedState, DeliveryProblem, EvidenceCapture, EvidenceFamily, NativeProjection, Result, Roster, invalid,
    mssql::memory_failures::MemoryBuffer, remap_integrity,
};
use crate::{
    RetainedFailureReport, collected_resource_analysis::CollectedResourceAnalysis, facts::NativeFailureRead,
    telemetry::CollectionDescription,
};
use culprit_evidence::original_projection::{admit_records_in, validate_native_records};
use culprit_model::locate_error;

pub fn memory_failures(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<RetainedFailureReport>> {
    Buffer::memory(capture.source())?.collected(capture, None)
}

pub fn memory_failures_in(
    capture: &EvidenceCapture,
    roster: &Roster,
) -> Result<CollectedResourceAnalysis<RetainedFailureReport>> {
    Buffer::memory(capture.source())?.collected(capture, Some(roster))
}

pub fn memory_failures_from_original(original: &NativeProjection<'_>) -> Result<RetainedFailureReport> {
    Buffer::memory(original.source())?.replay(original, None)
}

pub fn native_failures(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<RetainedFailureReport>> {
    Buffer::events(capture.source())?.collected(capture, None)
}

pub fn native_failures_in(
    capture: &EvidenceCapture,
    roster: &Roster,
) -> Result<CollectedResourceAnalysis<RetainedFailureReport>> {
    Buffer::events(capture.source())?.collected(capture, Some(roster))
}

pub fn native_failures_from_original(original: &NativeProjection<'_>) -> Result<RetainedFailureReport> {
    Buffer::events(original.source())?.replay(original, None)
}

fn unsupported() -> culprit_model::Error {
    DeliveryProblem::UnsupportedSchema.error()
}

enum Buffer<'a> {
    Memory(MemoryBuffer<'a>),
    Events(NativeFailureRead<'a>),
}

impl<'a> Buffer<'a> {
    fn memory(source: &'a CollectionDescription) -> Result<Self> {
        MemoryBuffer::bind(source).map(Self::Memory).ok_or_else(unsupported)
    }

    fn events(source: &'a CollectionDescription) -> Result<Self> {
        NativeFailureRead::bind(source).map(Self::Events).ok_or_else(unsupported)
    }

    fn collected(
        self,
        capture: &EvidenceCapture,
        roster: Option<&Roster>,
    ) -> Result<CollectedResourceAnalysis<RetainedFailureReport>> {
        if !capture.families().contains(&EvidenceFamily::OperationalSamples) {
            return Err(unsupported());
        }
        let report = self.replay(&capture.verified_original()?, roster)?;
        Ok(capture.with_report(report))
    }

    fn replay(self, original: &NativeProjection<'_>, roster: Option<&Roster>) -> Result<RetainedFailureReport> {
        let source = original.source();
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
            Self::Events(read) => {
                let evidence = read
                    .restore(input.into_rows())
                    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
                crate::analysis::native_failures::explain_qualified(&evidence, Some(&outcome), qualification)
            }
        }
    }
}

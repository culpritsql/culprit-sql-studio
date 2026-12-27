//! Preserve the authenticated failure buffer and its native row positions. A source
//! gap and an incomplete warehouse read both qualify the report without erasing rows.
use super::{
    CapturedState, DeliveryProblem, EvidenceCapture, EvidenceFamily, NativeProjection, Result, Roster, invalid,
};
use crate::{
    RetainedFailureReport, collected_resource_analysis::CollectedResourceAnalysis, facts::NativeFailureRead,
    retained_synthesis::remap_integrity, telemetry::CollectionDescription,
};
use culprit_evidence::original_projection::{admit_records_in, validate_native_records};
use culprit_model::locate_error;

pub fn native_failures(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<RetainedFailureReport>> {
    collected(capture, None)
}

pub fn native_failures_in(
    capture: &EvidenceCapture,
    roster: &Roster,
) -> Result<CollectedResourceAnalysis<RetainedFailureReport>> {
    collected(capture, Some(roster))
}

pub fn native_failures_from_original(original: &NativeProjection<'_>) -> Result<RetainedFailureReport> {
    replay(bound(original.source())?, original, None)
}

fn unsupported() -> culprit_model::Error {
    DeliveryProblem::UnsupportedSchema.error()
}

fn bound(source: &CollectionDescription) -> Result<NativeFailureRead<'_>> {
    NativeFailureRead::bind(source).ok_or_else(unsupported)
}

fn collected(
    capture: &EvidenceCapture,
    roster: Option<&Roster>,
) -> Result<CollectedResourceAnalysis<RetainedFailureReport>> {
    let read = bound(capture.source())?;
    if !capture.families().contains(&EvidenceFamily::OperationalSamples) {
        return Err(unsupported());
    }
    let report = replay(read, &capture.verified_original()?, roster)?;
    Ok(capture.with_report(report))
}

fn replay(
    read: NativeFailureRead<'_>,
    original: &NativeProjection<'_>,
    roster: Option<&Roster>,
) -> Result<RetainedFailureReport> {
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
    let evidence =
        read.restore(input.into_rows()).map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    crate::analysis::native_failures::explain_qualified(&evidence, Some(&outcome), qualification)
}

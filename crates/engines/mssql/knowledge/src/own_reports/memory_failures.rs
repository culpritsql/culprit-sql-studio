//! Requests that failed because memory ran out, from the server's own ring buffer.
use super::explained;
use crate::{
    facts::scan::{self, OwnScan},
    memory_failures,
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::message;
use culprit_protocol::{
    DiagnosticInputIneligibility, DiagnosticInputQualification, reports::retained_failure_report::RetainedFailureReport,
};

/// A scan keeps no original that a diagnosis could start from.
pub fn scanned<Scan: OwnScan, Diagnosis>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Option<Result<RetainedFailureReport<Diagnosis>, Refused>> {
    let read = scan::memory_failures(scan)?;
    let input =
        DiagnosticInputQualification::Ineligible { reason: DiagnosticInputIneligibility::OriginalSourceUnavailable };
    let report = memory_failures::explain(read, context.source(&read.source), input);
    explained(&read.source, message!("view.memory_failures.invalid_capture"), report)
}

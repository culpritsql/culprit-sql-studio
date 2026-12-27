//! Requests that failed because memory ran out, from the server's own ring buffer.

use super::{MssqlReport, explained};
use crate::{
    dataset::IncidentFamily,
    facts::{
        MssqlFact,
        scan::{self, OwnScan},
    },
    memory_failures::{self, MemoryFailureSnapshot, MssqlOutOfMemoryObservation},
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext},
    presentation::entries::ENTRY_LIMIT,
};
use culprit_model::{Error, Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error, message};
use culprit_protocol::{
    DiagnosticInputIneligibility, DiagnosticInputQualification,
    reports::retained_failure_report::RetainedFailureReport,
    saved_report::{OwnRead, ReadRow},
};
use serde_json::{Value, json};

pub type MemoryFailureReport = RetainedFailureReport<IncidentFamily>;

/// A scan keeps no original that a diagnosis could start from.
pub(super) fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let made = scan::memory_failures(scan).and_then(|read| {
        let input = DiagnosticInputQualification::Ineligible {
            reason: DiagnosticInputIneligibility::OriginalSourceUnavailable,
        };
        let report = memory_failures::explain(read, context.source(&read.source), input);
        explained(&read.source, message!("view.memory_failures.invalid_capture"), report)
    });
    Explained::from(made).map(|made| MssqlReport::MemoryFailures(Box::new(made)))
}

/// The buffer belongs to the server or the pool. A database that only leads to it can't stand in for them.
pub(super) fn saved<Request, Source, Row>(read: &OwnRead<'_, MssqlFact<Request, Source, Row>>) -> Result<MssqlReport> {
    let context = &read.context;
    let resource = MemoryFailureSnapshot::retained_resource(&context.target).ok_or_else(|| locate_error!(broken()))?;
    let outcome = read.only_outcome()?;
    let snapshot = MemoryFailureSnapshot::from_observations(
        outcome.source.as_str().to_owned(),
        context.observed_from.clone(),
        context.observed_until.clone(),
        resource.clone(),
        read.rows.iter().map(|row| failure(row).cloned()).collect::<Result<_>>()?,
    )
    .map_err(|_| locate_error!(broken()))?;
    let family = IncidentFamily::MemoryFailures;
    let input = match family.qualify(&context.target, &context.partition) {
        Ok(_) => DiagnosticInputQualification::Qualified { source: family },
        Err(reason) => DiagnosticInputQualification::Ineligible { reason },
    };
    let report = memory_failures::explain(&snapshot, Some(&outcome), input)?;
    Ok(MssqlReport::MemoryFailures(Box::new(report)))
}

fn failure<'a, Request, Source, Row>(
    row: &ReadRow<'a, MssqlFact<Request, Source, Row>>,
) -> Result<&'a MssqlOutOfMemoryObservation> {
    match row.own()? {
        MssqlFact::MssqlOutOfMemory(failure) if row.sample.is_plain() => Ok(failure),
        _ => Err(locate_error!(broken())),
    }
}

pub(super) fn shown(report: &MemoryFailureReport, policy: SqlDisclosure) -> Value {
    json!({
        "title": report.title,
        "summary": report.summary,
        "source_state": report.source_state,
        "source_reason": report.source_reason.as_ref().and_then(|reason| policy.sentence(reason.localized())),
        "incident_input": report.incident_input_explanation,
        "entries_retained": report.entries.len(),
        "entries": report.entries.iter().take(ENTRY_LIMIT).collect::<Vec<_>>(),
        "limitations": report.limitations,
    })
}

fn broken() -> Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;

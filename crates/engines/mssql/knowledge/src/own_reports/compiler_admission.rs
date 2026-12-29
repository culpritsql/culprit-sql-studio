//! Requests that wait for the memory to compile: from a scan, from one saved capture, and as text and JSON. Nothing here
//! borrows the statements of the scan or the host's clock.
use super::{MssqlReport, explained};
use crate::dataset::MssqlDataset;
use crate::{
    facts::{
        MssqlFact,
        scan::{self, OwnScan},
        snapshot::FactIn,
    },
    read_sources::query_store::COMPILATION_GATEWAYS,
    request_work::compiler::report::from_observations,
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext},
    presentation::{
        text::{BRIEF_FINDING_LIMIT, append_brief_details},
        work_summary::{OBSERVATION_DETAIL_CHARS, SourceQualification, Summary, append_entries_shown, render_summary},
    },
};
use culprit_model::{
    Error, Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error, message, t, without_secrets,
};
use culprit_mssql_portable::reports::admission::CompilerAdmissionReport;
use culprit_protocol::{DatasetFields, own_rows::HostRow, saved_report::OwnRead};
use serde_json::{Value, json};

pub(super) const GATEWAYS: DatasetFields<MssqlDataset> = DatasetFields::Native(MssqlDataset::CompilerAdmission);
pub(super) const SOURCES: &[&str] = &[COMPILATION_GATEWAYS.id];

/// How many requests and how many gateways the JSON names.
const ENTRIES: usize = 5;

pub(super) fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let report = scan::compiler_admission(scan).and_then(|read| {
        let report = if read.fits_database(&context.server.database) {
            read.explain(context.source(&read.source))
        } else {
            Err(Error::invalid(t!("view.compiler_admission.invalid")))
        };
        explained(&read.source, message!("view.compiler_admission.invalid"), report)
    });
    Explained::from(report).map(|report| MssqlReport::CompilerAdmission(Box::new(report)))
}

pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    if let Some(MssqlFact::FocusedCompilationAdmissionScope { result }) = read.scope
        && read.is_complete()
        && !result.matches_observations(&read.rows)
    {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    let coverage = read.only_outcome()?;
    let report = from_observations(coverage.source.as_str(), Some(&read.context), read.rows.iter(), Some(&coverage))?;
    Ok(MssqlReport::CompilerAdmission(Box::new(report)))
}

pub(super) fn text(report: &CompilerAdmissionReport) -> String {
    let waiters = report.waiters.iter().map(|entry| (entry.title.as_str(), entry.explanation.as_str()));
    let gateways = report.gateways.iter().map(|entry| (entry.title.as_str(), entry.explanation.as_str()));
    let entries: Vec<_> = waiters
        .chain(gateways)
        .take(BRIEF_FINDING_LIMIT)
        .map(|(title, explanation)| t!("evidence.cli.observation_entry", title = title, explanation = explanation))
        .collect();
    let summary = Summary {
        title: &report.title,
        summary: &report.summary,
        source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
        limitations: &report.limitations,
    };
    render_summary(summary, |written| {
        append_brief_details(written, entries.iter().map(String::as_str), OBSERVATION_DETAIL_CHARS);
        append_entries_shown(written, BRIEF_FINDING_LIMIT, report.waiters.len() + report.gateways.len());
    })
}

pub(super) fn shown(report: &CompilerAdmissionReport, policy: SqlDisclosure) -> Value {
    let reason = report.source_reason.as_ref().and_then(|reason| policy.sentence(reason.localized()));
    json!({
        "title": report.title,
        "summary": report.summary,
        "source_state": report.source_state,
        "source_reason": reason,
        "waiters_retained": report.waiters.len(),
        "gateways_retained": report.gateways.len(),
        "waiters": report.waiters.iter().take(ENTRIES).map(|entry| json!({
            "observation_key": without_secrets(&entry.observation_key),
            "title": entry.title,
            "explanation": entry.explanation,
            "investigation": entry.investigation,
            "verify": entry.verify,
        })).collect::<Vec<_>>(),
        "gateways": report.gateways.iter().take(ENTRIES).map(|entry| json!({
            "observation_key": without_secrets(&entry.observation_key),
            "title": entry.title,
            "explanation": entry.explanation,
        })).collect::<Vec<_>>(),
        "limitations": report.limitations,
    })
}

#[cfg(test)]
mod tests;

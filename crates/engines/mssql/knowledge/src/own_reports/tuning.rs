//! What automatic tuning, the recommendations, the forced plans and the hints of Query Store say, from one saved capture.
//! No scan has this report: there, the checks read these rows.
use super::MssqlReport;
use crate::{facts::snapshot::FactIn, replica::is_database_copy, workload_advice::tuning::report};
use culprit_check_kit::presentation::{
    entries::{ENTRY_LIMIT, summary},
    text::{BRIEF_FINDING_LIMIT, append_brief_titles},
    work_summary::{SourceQualification, Summary, append_entries_shown, render_summary},
};
use culprit_model::{
    Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error, message, without_secrets,
};
use culprit_mssql_portable::reports::tuning::TuningReport;
use culprit_protocol::{SourcePartition, own_rows::HostRow, saved_report::OwnRead};
use serde_json::{Value, json};

/// A forced plan of one server says nothing about its copies. So a read of one server has to name it, and one of a copy says
/// whose advice this is. No page of Microsoft says whether a copy keeps recommendations of its own.
pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    let broken = || locate_error!(DeliveryProblem::Integrity.error());
    let context = &read.context;
    let is_a_copy = is_database_copy(&context.target, &context.partition);
    if context.partition != SourcePartition::Target && !context.names_its_instance() && !is_a_copy {
        return Err(broken());
    }
    let rows = read.rows.iter().map(|row| Some((row.sample.source.as_str(), row.own().ok()?.tuning_evidence()?)));
    let mut report = report::explain(rows, &read.outcomes()?)?;
    if context.database_writable == Some(false) {
        report.limitations.insert(0, message!("view.tuning.limit.read_only").into());
    }
    Ok(MssqlReport::Tuning(Box::new(report)))
}

pub(super) fn text(report: &TuningReport) -> String {
    let summary = Summary {
        title: &report.title,
        summary: &report.summary,
        source: SourceQualification::Multiple(&report.sources),
        limitations: &report.limitations,
    };
    let titles = report.entries.iter().map(|entry| entry.title.as_str());
    render_summary(summary, |written| {
        append_brief_titles(written, titles);
        append_entries_shown(written, BRIEF_FINDING_LIMIT, report.entries.len());
    })
}

pub(super) fn shown(report: &TuningReport, policy: SqlDisclosure) -> Value {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        json!({
            "source": entry.source,
            "observation_key": without_secrets(&entry.observation_key),
            "scope": entry.scope,
            "title": entry.title,
            "explanation": entry.explanation,
            "investigation": entry.investigation,
            "verify": entry.verify,
        })
    });
    let entries = entries.collect();
    let (title, text) = (&report.title, &report.summary);
    let mut value = summary(title, text, None, None, &report.limitations, report.entries.len(), entries);
    let sources = report.sources.iter().map(|source| {
        let reason = source.reason.as_ref().and_then(|reason| policy.sentence(reason));
        json!({ "source": source.source, "state": source.state, "reason": reason })
    });
    value["sources"] = sources.collect();
    value
}

#[cfg(test)]
mod tests;

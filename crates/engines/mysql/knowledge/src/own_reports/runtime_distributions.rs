//! How long the statements of a database took, population by population: from a saved capture, and as text and JSON.

use super::MysqlReport;
use crate::{
    facts::MysqlFact,
    runtime_distribution_report::{self, RecordedDistribution},
    synthesis::verify_runtime_distribution_bounds,
};
use culprit_check_kit::presentation::{
    entries::ENTRY_LIMIT,
    mask::mask_source_outcome,
    text::append_brief_titles,
    work_summary::{SourceQualification, Summary, render_summary},
};
use culprit_model::{
    ObservationBounds, Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error, without_secrets,
};
use culprit_mysql_portable::reports::RuntimeDistributionReport;
use culprit_protocol::{
    own_rows::SharedBody,
    saved_report::{OwnRead, ReadBody},
};
use serde_json::{Value, json};

pub(super) fn saved<Row, Read, Focus>(read: &OwnRead<'_, MysqlFact<Row, Read, Focus>>) -> Result<MysqlReport> {
    let bounds = ObservationBounds::new(&read.context.observed_from, &read.context.observed_until)
        .ok_or_else(|| locate_error!(invalid()))?;
    let populations = read.rows.iter().map(|row| {
        let ReadBody::Shared(SharedBody::RuntimeDistribution(point)) = row.body else {
            return Err(locate_error!(invalid()));
        };
        verify_runtime_distribution_bounds(&bounds, point)?;
        Ok(RecordedDistribution { sample: row.sample, point })
    });
    let made = runtime_distribution_report::explain(&populations.collect::<Result<Vec<_>>>()?, &read.outcomes()?)?;
    Ok(MysqlReport::RuntimeDistributions(Box::new(made)))
}

pub(super) fn text(report: &RuntimeDistributionReport) -> String {
    let summary = Summary {
        title: &report.title,
        summary: &report.summary,
        source: SourceQualification::Multiple(&report.sources),
        limitations: &report.limitations,
    };
    render_summary(summary, |text| append_brief_titles(text, report.entries.iter().map(|entry| entry.title.as_str())))
}

pub(super) fn shown(report: &RuntimeDistributionReport, policy: SqlDisclosure) -> Value {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        json!({
            "observation_key": without_secrets(&entry.observation_key).into_owned(),
            "observed_at": entry.observed_at,
            "title": entry.title, "explanation": entry.explanation, "metrics": entry.metrics,
            "investigation": entry.investigation, "verify": entry.verify,
        })
    });
    json!({
        "title": report.title,
        "summary": report.summary,
        "sources": report.sources.iter().map(|source| mask_source_outcome(source, policy)).collect::<Vec<_>>(),
        "entries_retained": report.entries.len(),
        "entries": entries.collect::<Vec<_>>(),
        "limitations": report.limitations,
    })
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;

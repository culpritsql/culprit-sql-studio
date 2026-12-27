//! Which tables have a full-text index, and how it is kept up to date: from a scan, from one saved capture, and as text and
//! JSON. It says nothing about a query or about a filling that is running.
use super::{
    MssqlReport, explained,
    table_catalog::{catalog, tables},
};
use crate::{
    catalog::{
        interpretation::{CatalogOriginal, CatalogSource},
        tables::{TableFullTextEntry, TableFullTextReport},
    },
    facts::{scan::OwnScan, snapshot::FactIn},
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext},
    presentation::{
        entries::{ENTRY_LIMIT, summary},
        statement, text,
        work_summary::{OBSERVATION_DETAIL_CHARS, SourceQualification, Summary, render_summary},
    },
};
use culprit_model::{
    Result, coverage::sources::TABLES, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error, message,
    t,
};
use culprit_protocol::{
    own_rows::HostRow,
    saved_report::{OwnRead, SavedRows},
};
use serde_json::{Value, json};

pub(super) fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let report = catalog(context).full_text(tables(scan));
    let report = explained(TABLES, message!("view.table_full_text.invalid"), report).and_then(Result::transpose);
    Explained::from(report).map(|report| MssqlReport::TableFullText(Box::new(report)))
}

pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    let report = CatalogOriginal::from_read::<Row>(read, CatalogSource::Recorded)?.full_text()?;
    Ok(MssqlReport::TableFullText(Box::new(report)))
}

pub(super) fn text(report: &TableFullTextReport) -> String {
    let source = SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() };
    render_summary(
        Summary { title: &report.title, summary: &report.summary, source, limitations: &report.limitations },
        |written| {
            if let (Some(from), Some(until)) = (&report.observed_from, &report.observed_until) {
                written.push('\n');
                written.push_str(&t!("view.wait_counters.bounds", from = from, until = until));
            }
            let entries: Vec<_> = report.entries.iter().take(text::BRIEF_FINDING_LIMIT).map(line).collect();
            text::append_brief_details(written, entries.iter().map(String::as_str), OBSERVATION_DETAIL_CHARS);
        },
    )
}

fn line(entry: &TableFullTextEntry) -> String {
    let (schema, table) = (statement::preview(&entry.schema), statement::preview(&entry.table));
    let mut line = format!("{schema}.{table}: {}", entry.summary);
    for metric in &entry.metrics {
        if let Some(value) = &metric.text {
            line.push_str(" · ");
            line.push_str(&t!("view.counter_ratios.cli.metric", label = &metric.label, value = value));
        }
    }
    for sentence in [&entry.qualification, &entry.verify] {
        line.push(' ');
        line.push_str(sentence);
    }
    line
}

/// The names of tables and Culprit's own words, but the reason of a failed read can hold the server's.
pub(super) fn shown(report: &TableFullTextReport, policy: SqlDisclosure) -> Value {
    let (reason, limitations) = report.disclosed_source_and_limitations(policy);
    value(report, reason.as_deref(), &limitations)
}

pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    _: &dyn SavedRows<FactIn<Row>>,
    _: Option<SqlDisclosure>,
) -> Result<Value> {
    let MssqlReport::TableFullText(report) = report else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    Ok(value(report, report.source_reason.as_deref(), &report.limitations))
}

/// What the report says about one table, for an answer that is about this table alone.
pub fn table_fields(entry: &TableFullTextEntry) -> Value {
    json!({
        "summary": entry.summary,
        "metrics": entry.metrics,
        "qualification": entry.qualification,
        "verify": entry.verify,
    })
}

fn value(report: &TableFullTextReport, reason: Option<&str>, limitations: &[String]) -> Value {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let mut value = table_fields(entry);
        value["schema"] = json!(entry.schema);
        value["table"] = json!(entry.table);
        value
    });
    let mut value = summary(
        &report.title,
        &report.summary,
        report.source_state,
        reason,
        limitations,
        report.entries.len(),
        entries.collect(),
    );
    value["read_complete"] = json!(report.read_complete);
    value["native_rows"] = json!(report.native_rows);
    value["observed_rows"] = json!(report.observed_rows);
    value
}

#[cfg(test)]
mod tests;

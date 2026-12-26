//! Which tables keep their old rows in a history table, and for how long: from a scan, from one saved capture, and as text
//! and JSON. What the cleanup of a history really removed is another report.
use super::{
    MssqlReport, explained,
    table_catalog::{catalog, tables},
};
use crate::{
    catalog::{
        interpretation::{CatalogOriginal, CatalogSource},
        tables::TableTemporalReport,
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
    let report = catalog(context).temporal(tables(scan));
    let report = explained(TABLES, message!("view.table_temporal.invalid"), report).and_then(Result::transpose);
    Explained::from(report).map(|report| MssqlReport::TableTemporal(Box::new(report)))
}

pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    let report = CatalogOriginal::from_read::<Row>(read, CatalogSource::Recorded)?.temporal()?;
    Ok(MssqlReport::TableTemporal(Box::new(report)))
}

pub(super) fn text(report: &TableTemporalReport) -> String {
    let source = SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() };
    render_summary(
        Summary { title: &report.title, summary: &report.summary, source, limitations: &report.limitations },
        |written| {
            if let (Some(from), Some(until)) = (&report.observed_from, &report.observed_until) {
                written.push('\n');
                written.push_str(&t!("view.wait_counters.bounds", from = from, until = until));
            }
            let entries = report.entries.iter().take(text::BRIEF_FINDING_LIMIT).map(|entry| {
                let field = |field: &crate::catalog::tables::TableTemporalField| {
                    t!("view.counter_ratios.cli.metric", label = &field.label, value = &field.text)
                };
                let fields = entry.fields.iter().map(field).collect::<Vec<_>>().join(" · ");
                let (schema, table) = (statement::preview(&entry.schema), statement::preview(&entry.table));
                format!("{schema}.{table}: {fields} {}", report.qualification)
            });
            let entries: Vec<_> = entries.collect();
            text::append_brief_details(written, entries.iter().map(String::as_str), OBSERVATION_DETAIL_CHARS);
        },
    )
}

/// The names of tables and Culprit's own words, but the reason of a failed read can hold the server's.
pub(super) fn shown(report: &TableTemporalReport, policy: SqlDisclosure) -> Value {
    let (reason, limitations) = report.disclosed_source_and_limitations(policy);
    value(report, reason.as_deref(), &limitations)
}

pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    _: &dyn SavedRows<FactIn<Row>>,
    _: Option<SqlDisclosure>,
) -> Result<Value> {
    let MssqlReport::TableTemporal(report) = report else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    Ok(value(report, report.source_reason.as_deref(), &report.limitations))
}

fn value(report: &TableTemporalReport, reason: Option<&str>, limitations: &[String]) -> Value {
    let entry = |entry: &crate::catalog::tables::TableTemporalEntry| json!({"schema": entry.schema, "table": entry.table, "fields": entry.fields});
    let mut value = summary(
        &report.title,
        &report.summary,
        report.source_state,
        reason,
        limitations,
        report.entries.len(),
        report.entries.iter().take(ENTRY_LIMIT).map(entry).collect(),
    );
    value["qualification"] = json!(report.qualification);
    value["read_complete"] = json!(report.read_complete);
    value["native_rows"] = json!(report.native_rows);
    value["observed_rows"] = json!(report.observed_rows);
    value["observed_from"] = json!(report.observed_from);
    value["observed_until"] = json!(report.observed_until);
    value
}

#[cfg(test)]
mod tests;

//! Which indexed views the database has: from a scan, from one saved capture, and as text and JSON. The scan's own list and
//! each saved read stay separate reports.
use super::{
    MssqlReport,
    index_configuration::{ENTRY_LIMIT, NAME_LIMIT, append_entry, entry_value, line},
    names, replayed,
};
use crate::{
    catalog::{
        indexes::indexed_views_report::{
            CAPTURE, IndexedViewIndexEntry, IndexedViewsReport, current, explain_capture, unavailable,
        },
        interpretation::CatalogOriginal,
    },
    facts::{
        scan::{self, OwnScan, SavedOriginals},
        snapshot::FactIn,
    },
};
use culprit_check_kit::{
    own_reports::{Explained, Refused, ReportContext, only},
    presentation::{
        mask::mask_source_outcome,
        statement::{bounded_text, preview},
        work_summary::{SourceQualification, Summary, render_summary},
    },
};
use culprit_model::{
    Result, SourceOutcome, coverage::sources::INDEXES, disclosure::SqlDisclosure, format, i18n, key, message, t,
};
use culprit_mssql_portable::reports::catalog::{MssqlIndexUsage, MssqlIndexUsageCounters};
use culprit_protocol::{
    own_rows::HostRow,
    saved_report::{OwnRead, SavedRows},
};
use serde_json::{Value, json};

const COLUMN_LIMIT: usize = 8;

pub(super) fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let invalid = || message!("view.indexed_views.invalid");
    let mut reports = Vec::new();
    if let Some(catalog) = scan::indexed_views(scan) {
        match current(&context.server.engine, context.sources, catalog) {
            Ok(report) => reports.push(Ok(report)),
            // The scan names the failure, and the section stays in its place and says it too.
            Err(_) => {
                reports.push(Err(Refused { source: INDEXES.to_owned(), reason: invalid() }));
                reports.push(Ok(unavailable(&invalid())));
            }
        }
    }
    reports.extend(replayed::<Scan, _>(
        SavedOriginals::IndexedViews.iter(scan),
        explain_capture,
        unavailable,
        invalid(),
        |shown, total| message!("view.indexed_views.presentation_limited", shown = shown, total = total),
    ));
    Explained::parts(reports, MssqlReport::IndexedViews)
}

pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    Ok(MssqlReport::IndexedViews(vec![CatalogOriginal::from_read::<Row>(read, CAPTURE)?.indexed_views()?]))
}

pub(super) fn text(report: &IndexedViewsReport) -> String {
    let source = SourceQualification::Single { state: Some(report.source.state), reason: report.source.reason_text() };
    let mut text = render_summary(
        Summary { title: &report.title, summary: &report.summary, source, limitations: &report.limitations },
        |_| {},
    );
    line(&mut text, &report.qualification);
    if let Some(context) = &report.context {
        let (from, until) = (&context.observed_from, &context.observed_until);
        line(&mut text, &t!("view.wait_counters.bounds", from = from, until = until));
    }
    for entry in report.entries.iter().take(ENTRY_LIMIT) {
        append_view(&mut text, entry);
    }
    if report.entries.len() > ENTRY_LIMIT {
        let total = report.entries.len();
        line(&mut text, &t!("view.indexed_views.presentation_limited", shown = ENTRY_LIMIT, total = total));
    }
    for limitation in report.limitations.iter().skip(1) {
        line(&mut text, limitation);
    }
    text
}

fn append_view(text: &mut String, entry: &IndexedViewIndexEntry) {
    text.push('\n');
    let heading = t!(
        "view.indexed_views.entry",
        schema = preview(&entry.parent_schema),
        parent = preview(&entry.parent_name),
        index = preview(&entry.index_name),
        native_type = preview(&entry.native_type)
    );
    line(text, &heading);
    let state = |yes: bool| if yes { "true" } else { "false" };
    let (unique, disabled) = (state(entry.unique), state(entry.disabled));
    line(text, &t!("view.indexed_views.index_state", unique = unique, disabled = disabled));
    if let Some(bytes) = entry.reserved_bytes {
        line(text, &t!("view.indexed_views.reserved", bytes = format::digits(bytes.into())));
    }
    let state = match &entry.usage {
        MssqlIndexUsage::Observed(usage) if usage.row_present => "present",
        MssqlIndexUsage::Observed(_) => "absent",
        MssqlIndexUsage::NotCollected => "not-collected",
        MssqlIndexUsage::NotApplicable => "not-applicable",
    };
    line(text, &t!("view.indexed_views.usage", state = state));
    if let MssqlIndexUsage::Observed(usage) = &entry.usage
        && usage.row_present
    {
        append_usage(text, usage);
    }
    if let Some(configuration) = &entry.configuration {
        append_entry(text, configuration);
    }
}

fn append_usage(text: &mut String, usage: &MssqlIndexUsageCounters) {
    for (label, value) in [
        (key!("view.indexed_views.user_seeks"), usage.user_seeks),
        (key!("view.indexed_views.user_scans"), usage.user_scans),
        (key!("view.indexed_views.user_lookups"), usage.user_lookups),
        (key!("view.indexed_views.user_updates"), usage.user_updates),
    ] {
        let value = value.map(|value| format::digits(value.into()));
        let value = value.unwrap_or_else(|| t!("ui.memory_failures.not_reported"));
        line(text, &t!("view.counter_ratios.cli.metric", label = i18n::t(label, &[]), value = value));
    }
}

/// Counts and names without a secret in them, but the reason of a failed read can hold the server's words.
pub(super) fn shown(report: &IndexedViewsReport, policy: SqlDisclosure) -> Value {
    value(report, &mask_source_outcome(&report.source, policy), names::masked)
}

pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    _: &dyn SavedRows<FactIn<Row>>,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    let reports: &[_] = if let MssqlReport::IndexedViews(reports) = report { reports } else { &[] };
    let report = only(reports)?;
    Ok(match policy {
        Some(policy) => shown(report, policy),
        None => value(report, &report.source, str::to_owned),
    })
}

fn value(report: &IndexedViewsReport, source: &SourceOutcome, name: fn(&str) -> String) -> Value {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| view_value(entry, name)).collect::<Vec<_>>();
    json!({
        "title": report.title,
        "summary": report.summary,
        "qualification": report.qualification,
        "historical_context": report.context.is_some(),
        "read_bounds": report.context.as_ref().map(|context| {
            json!({"from": context.observed_from, "until": context.observed_until})
        }),
        "source": source,
        "read_complete": report.read_complete,
        "native_index_rows": report.native_index_rows,
        "observed_index_rows": report.observed_index_rows,
        "observed_view_indexes": report.observed_view_indexes,
        "returned_entries": entries.len(),
        "entries_limited": report.entries_limited || report.entries.len() > ENTRY_LIMIT,
        "entries": entries,
        "limitations": report.limitations,
    })
}

fn view_value(entry: &IndexedViewIndexEntry, name: fn(&str) -> String) -> Value {
    let named = |text: &str| bounded_text(&name(text), NAME_LIMIT);
    let columns = entry.columns.iter().take(COLUMN_LIMIT).map(|column| {
        json!({
            "column_id": column.column_id,
            "index_column_id": column.index_column_id,
            "name": named(&column.name),
            "key_ordinal": column.key_ordinal,
            "descending": column.descending,
            "included": column.included,
        })
    });
    json!({
        "parent_object": entry.parent_object,
        "parent_schema": named(&entry.parent_schema),
        "parent_name": named(&entry.parent_name),
        "parent_modified_without_offset": entry.parent_modified_without_offset,
        "index_id": entry.index_id,
        "index_name": named(&entry.index_name),
        "type_code": entry.type_code,
        "native_type": bounded_text(&entry.native_type, NAME_LIMIT),
        "unique": entry.unique,
        "disabled": entry.disabled,
        "reserved_bytes": entry.reserved_bytes,
        "native_columns": entry.native_columns,
        "returned_columns": entry.columns.len().min(COLUMN_LIMIT),
        "columns_limited": entry.columns_limited || entry.columns.len() > COLUMN_LIMIT,
        "columns": columns.collect::<Vec<_>>(),
        "usage": entry.usage,
        "configuration": entry.configuration.as_deref().map(|configuration| entry_value(configuration, name)),
    })
}

#[cfg(test)]
mod tests;

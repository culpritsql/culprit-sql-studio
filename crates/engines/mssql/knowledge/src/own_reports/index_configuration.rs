//! How the indexes and heaps are stored: from a scan, from one saved capture, and as text and JSON. The scan's own indexes,
//! its heaps and each saved read stay separate reports, and none is joined to another by its name.
use super::{
    MssqlReport, explained, names, replayed,
    table_catalog::{catalog, tables},
};
use crate::{
    catalog::{
        indexes::configuration_report::{
            CAPTURE, IndexConfigurationEntry, IndexConfigurationField, IndexConfigurationReport, explain_capture,
            unavailable,
        },
        interpretation::{CatalogOriginal, scan::Index},
    },
    facts::{
        scan::{OwnScan, SavedOriginals},
        snapshot::FactIn,
    },
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext, only},
    presentation::{
        statement::{bounded_text, preview},
        work_summary::{SourceQualification, Summary, render_summary},
    },
};
use culprit_model::{
    Result,
    coverage::sources::{INDEXES, TABLES},
    disclosure::SqlDisclosure,
    format, message, t,
};
use culprit_protocol::{
    own_rows::HostRow,
    saved_report::{OwnRead, SavedRows},
};
use serde_json::{Value, json};

pub(super) const ENTRY_LIMIT: usize = 3;
const PARTITION_LIMIT: usize = 8;
pub(super) const NAME_LIMIT: usize = 256;

pub(super) fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let invalid = || message!("view.index_configuration.invalid");
    let catalog = catalog(context);
    let indexes = explained(INDEXES, invalid(), catalog.indexes(scan.indexes().map(Index::from)));
    let heaps = explained(TABLES, invalid(), catalog.heaps(tables(scan)));
    let originals = replayed::<Scan, _>(
        SavedOriginals::IndexConfigurations.iter(scan),
        explain_capture,
        unavailable,
        invalid(),
        |shown, total| message!("view.index_configuration.presentation_limited", shown = shown, total = total),
    );
    let reports = [indexes, heaps].into_iter().flatten().filter_map(Result::transpose).chain(originals);
    Explained::parts(reports, MssqlReport::IndexConfiguration)
}

pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    Ok(MssqlReport::IndexConfiguration(vec![CatalogOriginal::from_read::<Row>(read, CAPTURE)?.configurations()?]))
}

pub(super) fn text(report: &IndexConfigurationReport) -> String {
    let source = SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() };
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
        append_entry(&mut text, entry);
    }
    if report.entries.len() > ENTRY_LIMIT {
        let total = report.entries.len();
        line(&mut text, &t!("view.index_configuration.presentation_limited", shown = ENTRY_LIMIT, total = total));
    }
    for limitation in report.limitations.iter().skip(1) {
        line(&mut text, limitation);
    }
    text
}

pub(super) fn line(text: &mut String, line: &str) {
    text.push('\n');
    text.push_str(line);
}

/// The settings of one index or heap, and of its partitions.
pub(super) fn append_entry(text: &mut String, entry: &IndexConfigurationEntry) {
    text.push('\n');
    let index = entry.index_name.as_deref().map(preview);
    let heading = t!(
        "view.index_configuration.entry",
        schema = preview(&entry.parent_schema),
        table = preview(&entry.parent_name),
        index = index.unwrap_or_else(|| t!("view.index_configuration.heap"))
    );
    line(text, &heading);
    append_fields(text, &entry.fields);
    for partition in entry.partitions.iter().take(PARTITION_LIMIT) {
        let heading = t!(
            "view.index_configuration.partition",
            number = format::digits(partition.partition_number.to_string()),
            id = format::digits(partition.partition_id.clone()),
            hobt = format::digits(partition.hobt_id.clone())
        );
        line(text, &heading);
        append_fields(text, &partition.fields);
    }
    if entry.retained_partitions as usize > PARTITION_LIMIT {
        let limited = t!(
            "view.index_configuration.partition_presentation_limited",
            shown = entry.partitions.len().min(PARTITION_LIMIT),
            total = entry.retained_partitions
        );
        line(text, &limited);
    }
    for limitation in &entry.limitations {
        line(text, limitation);
    }
}

fn append_fields(text: &mut String, fields: &[IndexConfigurationField]) {
    for field in fields {
        line(text, &t!("view.counter_ratios.cli.metric", label = &field.label, value = preview(&field.text)));
    }
}

/// Settings and names without a secret in them, but the reason of a failed read can hold the server's words.
pub fn shown(report: &IndexConfigurationReport, policy: SqlDisclosure) -> Value {
    let reason = report.source_reason.as_ref().and_then(|reason| policy.sentence(reason.localized()));
    value(report, reason.as_deref(), names::masked)
}

pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    _: &dyn SavedRows<FactIn<Row>>,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    let reports: &[_] = if let MssqlReport::IndexConfiguration(reports) = report { reports } else { &[] };
    let report = only(reports)?;
    Ok(match policy {
        Some(policy) => shown(report, policy),
        None => value(report, report.source_reason.as_deref(), str::to_owned),
    })
}

fn value(report: &IndexConfigurationReport, reason: Option<&str>, name: fn(&str) -> String) -> Value {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| entry_value(entry, name)).collect::<Vec<_>>();
    json!({
        "dataset": report.dataset,
        "historical_context": report.context.is_some(),
        "read_bounds": report.context.as_ref().map(|context| {
            json!({"from": context.observed_from, "until": context.observed_until})
        }),
        "title": report.title,
        "summary": report.summary,
        "qualification": report.qualification,
        "source_state": report.source_state,
        "source_reason": reason,
        "read_complete": report.read_complete,
        "native_rows": report.native_rows,
        "observed_rows": report.observed_rows,
        "presented_rows": report.presented_rows,
        "returned_rows": entries.len(),
        "entries_limited": report.entries_limited || report.entries.len() > ENTRY_LIMIT,
        "entries": entries,
        "limitations": report.limitations,
    })
}

pub(super) fn entry_value(entry: &IndexConfigurationEntry, name: fn(&str) -> String) -> Value {
    let named = |text: &str| bounded_text(&name(text), NAME_LIMIT);
    json!({
        "parent_schema": named(&entry.parent_schema),
        "parent_name": named(&entry.parent_name),
        "index_name": entry.index_name.as_deref().map(named),
        "parent_kind": entry.parent_kind,
        "parent_object": entry.parent_object,
        "index_id": entry.index_id,
        "type_code": entry.type_code,
        "parent_modified_without_offset": entry.parent_modified_without_offset,
        "fields": entry.fields,
        "partition_identity_availability": entry.partition_identity_availability,
        "partitions_complete": entry.partitions_complete,
        "retained_partitions": entry.retained_partitions,
        "returned_partitions": entry.partitions.len().min(PARTITION_LIMIT),
        "partitions_limited": entry.partitions_limited || entry.partitions.len() > PARTITION_LIMIT,
        "partitions": entry.partitions.iter().take(PARTITION_LIMIT).collect::<Vec<_>>(),
        "limitations": entry.limitations,
    })
}

#[cfg(test)]
pub(super) mod tests;

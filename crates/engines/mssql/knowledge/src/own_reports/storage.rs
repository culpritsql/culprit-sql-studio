//! Files and allocated space: from a scan, from one saved capture, and as text and JSON.
use super::{MssqlReport, explained};
use crate::{
    facts::{
        scan::{self, OwnScan},
        snapshot::FactIn,
    },
    pressure_checks::allocation::FILE_CAPACITY_SOURCE,
    resources::space::{
        allocations::AllocationEvidence,
        read::StorageRead,
        report::{StorageEntry, StorageReport, explain},
    },
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext},
    presentation::{
        entries::{ENTRY_LIMIT, summary},
        text::BRIEF_FINDING_LIMIT,
        work_summary::{OBSERVATION_DETAIL_CHARS, SourceQualification, Summary, render_summary},
    },
};
use culprit_model::{
    Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, format, locate_error, message,
    storage_summary::StorageField, t, without_secrets,
};
use culprit_protocol::{
    own_rows::HostRow,
    saved_report::{OwnRead, SavedRows},
};
use serde_json::{Value, json};

/// A chart that names its original is shown only together with that original.
pub(super) fn scanned<Scan: OwnScan>(_: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let read = scan::storage_read(scan);
    let report = AllocationEvidence::from_read(read, scan.spaces()).and_then(|_| read.map(explain).transpose());
    let report = explained(FILE_CAPACITY_SOURCE, message!("view.storage.invalid"), report);
    Explained::from(report.and_then(|report| report.transpose())).map(|report| MssqlReport::Storage(Box::new(report)))
}

pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    let read = StorageRead::from_source(read, &read.rows, read.is_complete())?;
    Ok(MssqlReport::Storage(Box::new(explain(&read)?)))
}

/// The files as a whole, and then the first entries with what says how full they are.
pub(super) fn text(report: &StorageReport) -> String {
    let source = SourceQualification::Multiple(&report.sources);
    let summary = Summary { title: &report.title, summary: &report.summary, source, limitations: &report.limitations };
    render_summary(summary, |text| {
        let (from, until) = report.context.bounds();
        let entries = &report.entries[..report.entries.len().min(BRIEF_FINDING_LIMIT)];
        let digits = |count: u32| format::digits(count.to_string());
        line(text, &t!("view.wait_counters.bounds", from = from, until = until));
        line(
            text,
            &t!(
                "view.wait_counters.cli.counts",
                native = digits(report.native_rows),
                observed = digits(report.observed_rows),
                presented = digits(report.presented_rows),
                printed = format::digits(entries.len().to_string())
            ),
        );
        if let Some(files) = &report.file_summary {
            text.push('\n');
            line(text, &files.title);
            line(text, &files.summary);
            files.fields.iter().for_each(|field| append_field(text, field));
            files.limitations.first().into_iter().for_each(|limitation| line(text, limitation));
        }
        for entry in entries {
            text.push('\n');
            line(text, &format::escaped_preview(&entry.title, OBSERVATION_DETAIL_CHARS).text);
            line(text, &entry.explanation);
            entry.fields.iter().filter(|field| says_how_full(field)).for_each(|field| append_field(text, field));
        }
    })
}

/// The JSON has the other fields too.
fn says_how_full(field: &StorageField) -> bool {
    match field.key.as_str() {
        "total_bytes"
        | "used_bytes"
        | "limit_bytes"
        | "growth_enabled"
        | "allocated_free_bytes"
        | "user_bytes"
        | "internal_bytes"
        | "version_bytes"
        | "size_pages"
        | "used_pages"
        | "page_size_bytes"
        | "maximum_size_pages"
        | "growth"
        | "growth_is_percent" => true,
        // Only a log has the one, and SQL Server doesn't describe every state.
        "reuse_wait" | "state_description" => field.value.is_some(),
        _ => false,
    }
}

fn append_field(text: &mut String, field: &StorageField) {
    let known = field.value.as_deref().map(|value| format::escaped_preview(value, OBSERVATION_DETAIL_CHARS).text);
    let value = known.unwrap_or_else(|| t!("ui.memory_failures.not_reported"));
    line(text, &t!("view.counter_ratios.cli.metric", label = &field.label, value = value));
}

fn line(text: &mut String, line: &str) {
    text.push('\n');
    text.push_str(line);
}

pub(super) fn shown(report: &StorageReport, policy: SqlDisclosure) -> Value {
    let mut value = value(
        report,
        |entry| json!({ "source": entry.source, "observation_key": without_secrets(&entry.observation_key) }),
    );
    let sources = report.sources.iter().map(|source| {
        let reason = source.reason.as_ref().and_then(|reason| policy.sentence(reason));
        json!({ "source": source.source, "state": source.state, "reason": reason })
    });
    value["sources"] = sources.collect();
    value
}

pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    rows: &dyn SavedRows<FactIn<Row>>,
    _: Option<SqlDisclosure>,
) -> Result<Value> {
    let MssqlReport::Storage(report) = report else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    Ok(value(report, |entry| json!({ "reference": rows.reference(&entry.observation_key) })))
}

/// `origin` says which row an entry was made from.
fn value(report: &StorageReport, origin: impl Fn(&StorageEntry) -> Value) -> Value {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let mut value = origin(entry);
        value["scope"] = json!(entry.scope);
        value["title"] = json!(entry.title);
        value["explanation"] = json!(entry.explanation);
        value["fields"] = json!(entry.fields);
        value
    });
    let entries = entries.collect();
    let state = Some(report.source_state);
    let mut value =
        summary(&report.title, &report.summary, state, None, &report.limitations, report.entries.len(), entries);
    value["file_summary"] = json!(report.file_summary);
    value["backend_presented_rows"] = json!(report.presented_rows);
    value["entries_limited"] = json!(report.entries_limited || report.entries.len() > ENTRY_LIMIT);
    value
}

#[cfg(test)]
mod tests;

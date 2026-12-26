//! Memory that memory-optimized tables use: from a scan that keeps whole captures, from one saved capture, and as text and
//! JSON. A later scan says nothing about the tables of an earlier read.
use super::{MssqlReport, count, replayed};
use crate::{
    facts::{
        scan::{OwnScan, SavedOriginals},
        snapshot::FactIn,
    },
    operations::table_memory::{TableMemoryReport, explain, unavailable},
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext, only},
    presentation::{
        statement,
        work_summary::{SourceQualification, Summary, append_remaining_limitations, metric_lines, native_work_summary},
    },
};
use culprit_model::{Result, disclosure::SqlDisclosure, message, without_secrets};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{
    DatasetFields,
    own_rows::HostRow,
    own_scan::RowOf,
    saved_report::{LendsRead, OwnRead, SavedRows},
};
use serde_json::{Value, json};

pub(super) fn scanned<Scan: OwnScan>(_: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let reports = replayed::<Scan, _>(
        SavedOriginals::TableMemory.iter(scan),
        |read| explain::<RowOf<Scan>>(&read.lend_read(DatasetFields::Native(MssqlDataset::TableMemory))?),
        unavailable,
        message!("view.table_memory.invalid"),
        |shown, total| message!("view.table_memory.presentation_limited", shown = count(shown), total = count(total)),
    );
    Explained::parts(reports, MssqlReport::TableMemory)
}

pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    Ok(MssqlReport::TableMemory(vec![explain(read)?]))
}

pub(super) fn text(report: &TableMemoryReport) -> String {
    let table = report.original.as_ref().map(|original| {
        format!("{}.{}", statement::preview(&original.metadata.schema), statement::preview(&original.metadata.name))
    });
    let mut text = native_work_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single {
                state: Some(report.source.state),
                reason: report.source.reason_text(),
            },
            limitations: &report.limitations,
        },
        table.as_deref().into_iter().map(|table| (table, metric_lines(&report.metrics).collect())),
    );
    append_remaining_limitations(&mut text, &report.limitations);
    text
}

pub(super) fn shown(report: &TableMemoryReport, policy: SqlDisclosure) -> Value {
    let reason = report.source.reason.as_ref().and_then(|reason| policy.sentence(reason));
    value(report, reason.as_deref(), |name| without_secrets(name).into_owned())
}

/// The operator of the machine that holds the capture sees the names and the reason as they were read.
pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    rows: &dyn SavedRows<FactIn<Row>>,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    let reports: &[_] = if let MssqlReport::TableMemory(reports) = report { reports } else { &[] };
    let report = only(reports)?;
    let mut shown = match policy {
        Some(policy) => shown(report, policy),
        None => value(report, report.source.reason_text(), str::to_owned),
    };
    if let Some(original) = report.original.as_ref().filter(|_| report.observed_rows == 1) {
        shown["entries"][0]["reference"] = json!(rows.reference(&original.target.key()?));
    }
    Ok(shown)
}

fn value(report: &TableMemoryReport, reason: Option<&str>, name: fn(&str) -> String) -> Value {
    let original = report.original.as_ref();
    let mut entries = Vec::new();
    if report.observed_rows == 1 {
        let observed_at = original.map(|original| &original.metadata.observed_at);
        entries.push(json!({"observed_at": observed_at, "metrics": report.metrics}));
    }
    json!({
        "title": report.title,
        "summary": report.summary,
        "source_state": report.source.state,
        "source_reason": reason,
        "limitations": report.limitations,
        "read_complete": report.read_complete,
        "native_rows": report.native_rows,
        "observed_rows": report.observed_rows,
        "entries_available": entries.len(),
        "entries_presented": entries.len(),
        "entries_omitted": 0,
        "entries_limited": false,
        "entries": entries,
        "selected_target": original.map(|original| json!({
            "database_id": original.target.database_id,
            "object_id": original.target.object_id,
            "schema": name(&original.metadata.schema),
            "table": name(&original.metadata.name),
        })),
        "original_read_bounds": original.map(|original| json!({
            "from": original.context.observed_from,
            "until": original.context.observed_until,
        })),
        "native_availability": original.map(|original| json!({
            "observed_at": original.metadata.observed_at,
            "memory_optimized": original.metadata.memory_optimized,
            "xtp_supported": original.metadata.xtp_supported,
            "dmv_permission": original.metadata.dmv_permission,
            "metadata_visible": original.metadata.metadata_visible,
            "layout_available": original.metadata.layout_available,
        })),
    })
}

#[cfg(test)]
mod tests;

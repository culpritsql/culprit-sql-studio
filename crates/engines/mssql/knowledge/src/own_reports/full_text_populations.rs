//! How full-text indexes are being filled: from a scan that keeps whole captures, from one saved capture, and as text and
//! JSON. A later scan doesn't say that an earlier filling has ended.
use super::{MssqlReport, count, replayed};
use crate::{
    facts::{
        scan::{OwnScan, SavedOriginals},
        snapshot::FactIn,
    },
    operations::full_text_populations::{
        FullTextPopulationEntry, FullTextPopulationOrigin, FullTextPopulationReport, explain, unavailable,
    },
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext, only},
    presentation::{
        entries::{ENTRY_LIMIT, summary},
        statement,
        work_summary::{SourceQualification, Summary, append_remaining_limitations, metric_lines, native_work_summary},
    },
};
use culprit_model::{Metric, Result, disclosure::SqlDisclosure, format, key, message, t, without_secrets};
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
        SavedOriginals::FullTextPopulations.iter(scan),
        |read| explain::<RowOf<Scan>>(&read.lend_read(DatasetFields::Native(MssqlDataset::FullTextPopulations))?),
        unavailable,
        message!("view.full_text_populations.invalid"),
        |shown, total| {
            message!("view.full_text_populations.presentation_limited", shown = count(shown), total = count(total))
        },
    );
    Explained::parts(reports, MssqlReport::FullTextPopulations)
}

pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    Ok(MssqlReport::FullTextPopulations(vec![explain(read)?]))
}

pub(super) fn text(report: &FullTextPopulationReport) -> String {
    let index = report.original.as_ref().map(asked_index);
    let entries = report.entries.iter().map(|entry| {
        let mut details = metric_lines(&entry.metrics).collect::<Vec<_>>();
        details.extend([report.investigation.clone(), report.verify.clone()]);
        (entry.summary.as_str(), details)
    });
    let index = index.as_ref().map(|(name, details)| (name.as_str(), details.clone()));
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
        index.into_iter().chain(entries),
    );
    append_remaining_limitations(&mut text, &report.limitations);
    text
}

/// The name of the table, and the numbers that say which of its indexes was asked about.
fn asked_index(original: &FullTextPopulationOrigin) -> (String, Vec<String>) {
    let (metadata, target) = (&original.metadata, &original.target);
    let name = |name: &Option<String>| {
        name.as_deref().map(statement::preview).unwrap_or_else(|| t!("view.full_text_populations.unknown"))
    };
    let observed = [Metric::said_text(key!("view.storage.field.observed_at"), metadata.observed_at.clone())];
    let mut details = metric_lines(&observed).collect::<Vec<_>>();
    details.push(t!(
        "view.full_text_populations.target",
        database = format::digits(target.table.database_id.to_string()),
        table = format::digits(target.table.object_id.to_string()),
        catalog = format::digits(target.catalog_id.to_string()),
        index = format::digits(target.unique_index_id.to_string())
    ));
    (format!("{}.{}", name(&metadata.schema), name(&metadata.table)), details)
}

/// Numbers, names and Culprit's own words, but the reason of a failed read can hold the server's.
pub(super) fn shown(report: &FullTextPopulationReport, policy: SqlDisclosure) -> Value {
    let reason = report.source.reason.as_ref().and_then(|reason| policy.sentence(reason));
    value(report, reason.as_deref(), |name| without_secrets(name).into_owned(), |_| None)
}

pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    rows: &dyn SavedRows<FactIn<Row>>,
    _: Option<SqlDisclosure>,
) -> Result<Value> {
    let reports: &[_] = if let MssqlReport::FullTextPopulations(reports) = report { reports } else { &[] };
    let report = only(reports)?;
    let reference = |entry: &FullTextPopulationEntry| Some(rows.reference(&entry.observation_key));
    Ok(value(report, report.source.reason_text(), str::to_owned, reference))
}

fn value(
    report: &FullTextPopulationReport,
    reason: Option<&str>,
    name: fn(&str) -> String,
    reference: impl Fn(&FullTextPopulationEntry) -> Option<String>,
) -> Value {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let mut value = json!({
            "observed_at": entry.observed_at,
            "position": entry.position,
            "status": entry.status,
            "summary": entry.summary,
            "metrics": entry.metrics,
            "investigation": report.investigation,
            "verify": report.verify,
        });
        if let Some(reference) = reference(entry) {
            value["reference"] = json!(reference);
        }
        value
    });
    let mut value = summary(
        &report.title,
        &report.summary,
        Some(report.source.state),
        reason,
        &report.limitations,
        report.entries.len(),
        entries.collect(),
    );
    if let Some(original) = &report.original {
        let target = &original.target;
        value["observed_at"] = json!(original.metadata.observed_at);
        value["selected_target"] = json!({
            "database_id": target.table.database_id,
            "object_id": target.table.object_id,
            "catalog_id": target.catalog_id,
            "unique_index_id": target.unique_index_id,
            "schema": original.metadata.schema.as_deref().map(name),
            "table": original.metadata.table.as_deref().map(name),
        });
        value["observed_from"] = json!(original.context.observed_from);
        value["observed_until"] = json!(original.context.observed_until);
    }
    value["native_rows"] = json!(report.native_rows);
    value["observed_rows"] = json!(report.observed_rows);
    value["read_complete"] = json!(report.read_complete);
    value
}

#[cfg(test)]
mod tests;

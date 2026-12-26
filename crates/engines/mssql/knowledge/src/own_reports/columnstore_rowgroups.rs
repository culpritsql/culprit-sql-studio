//! How the rows of a columnstore index lie in their row groups: from one saved capture, and as text and JSON. No scan keeps
//! such a capture, because row groups have no name that lasts from one read to the next.
use super::MssqlReport;
use crate::{
    columnstore_rowgroups::{ColumnstoreRowgroupEntry, ColumnstoreRowgroupReport, explain},
    facts::snapshot::FactIn,
};
use culprit_check_kit::presentation::{
    entries::{ENTRY_LIMIT, summary},
    work_summary::{SourceQualification, Summary, append_remaining_limitations, metric_lines, native_work_summary},
};
use culprit_model::{Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    own_rows::HostRow,
    saved_report::{OwnRead, SavedRows},
};
use serde_json::{Value, json};

pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    Ok(MssqlReport::ColumnstoreRowgroups(Box::new(explain(read)?)))
}

pub(super) fn text(report: &ColumnstoreRowgroupReport) -> String {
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
        report.entries.iter().map(|entry| {
            let mut details = metric_lines(&entry.metrics).collect::<Vec<_>>();
            details.extend([report.investigation.clone(), report.verify.clone()]);
            (entry.title.as_str(), details)
        }),
    );
    append_remaining_limitations(&mut text, &report.limitations);
    text
}

/// Numbers and Culprit's own words, but the reason of a failed read can hold the server's.
pub(super) fn shown(report: &ColumnstoreRowgroupReport, policy: SqlDisclosure) -> Value {
    let reason = report.source.reason.as_ref().and_then(|reason| policy.sentence(reason));
    value(report, reason.as_deref(), |_| None)
}

pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    rows: &dyn SavedRows<FactIn<Row>>,
    _: Option<SqlDisclosure>,
) -> Result<Value> {
    let MssqlReport::ColumnstoreRowgroups(report) = report else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    Ok(value(report, report.source.reason_text(), |entry| Some(rows.reference(&entry.observation_key))))
}

fn value(
    report: &ColumnstoreRowgroupReport,
    reason: Option<&str>,
    reference: impl Fn(&ColumnstoreRowgroupEntry) -> Option<String>,
) -> Value {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let mut value = json!({
            "observed_at": entry.observed_at,
            "partition_number": entry.partition_number,
            "row_group_id": entry.row_group_id,
            "state": entry.state,
            "title": entry.title,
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
    value["selected_target"] = json!({
        "database_id": report.target.table.database_id,
        "object_id": report.target.table.object_id,
        "index_id": report.target.index_id,
        "partition_number": report.target.partition_number,
    });
    value["native_rows"] = json!(report.native_rows);
    value["observed_rows"] = json!(report.observed_rows);
    value["read_complete"] = json!(report.read_complete);
    value
}

#[cfg(test)]
mod tests;

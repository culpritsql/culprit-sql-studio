//! The backups that the server still remembers: from one saved capture, and as text and JSON. No scan keeps such a capture.
//! It only takes the time of the last full backup from it.
use super::MssqlReport;
use crate::{
    backup_history::{BackupHistoryReport, explain},
    facts::snapshot::FactIn,
};
use culprit_check_kit::presentation::{
    entries::{ENTRY_LIMIT, summary},
    work_summary::{SourceQualification, Summary, append_remaining_limitations, native_work_summary},
};
use culprit_model::{Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error, without_secrets};
use culprit_mssql_portable::reports::backup::{BackupHistoryEntry, MssqlBackupRecord};
use culprit_protocol::{
    own_rows::HostRow,
    saved_report::{OwnRead, SavedRows},
};
use serde_json::{Value, json};

pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    Ok(MssqlReport::BackupHistory(Box::new(explain(read)?)))
}

pub(super) fn text(report: &BackupHistoryReport) -> String {
    let mut text = native_work_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: Some(report.source_state), reason: None },
            limitations: &report.limitations,
        },
        report.entries.iter().map(|entry| {
            (entry.title.as_str(), vec![entry.explanation.clone(), entry.investigation.clone(), entry.verify.clone()])
        }),
    );
    append_remaining_limitations(&mut text, &report.limitations);
    text
}

pub(super) fn shown(report: &BackupHistoryReport, _: SqlDisclosure) -> Value {
    value(report, |name| without_secrets(name).into_owned(), |_| None)
}

pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    rows: &dyn SavedRows<FactIn<Row>>,
    _: Option<SqlDisclosure>,
) -> Result<Value> {
    let MssqlReport::BackupHistory(report) = report else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    Ok(value(report, str::to_owned, |entry| Some(rows.reference(&entry.observation_key))))
}

/// The IDs of the database and of its recovery forks stay out: they prove which database was read and say nothing more.
fn value(
    report: &BackupHistoryReport,
    name: fn(&str) -> String,
    reference: impl Fn(&BackupHistoryEntry) -> Option<String>,
) -> Value {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let mut value = json!({
            "observed_at": entry.observed_at,
            "title": entry.title,
            "explanation": entry.explanation,
            "native_record": recorded(&entry.native, name),
            "investigation": entry.investigation,
            "verify": entry.verify,
        });
        if let Some(reference) = reference(entry) {
            value["reference"] = json!(reference);
        }
        value
    });
    let mut value = summary(
        &report.title,
        &report.summary,
        Some(report.source_state),
        None,
        &report.limitations,
        report.entries.len(),
        entries.collect(),
    );
    value["profile"] = json!(report.scope.profile);
    value["native_source"] = json!({
        "state": report.source.state,
        "records": report.source.records,
        "complete_scope": report.source.complete_scope,
        "error_code": report.source.error_code,
        "stopped": report.source.stopped,
    });
    value["read_complete"] = json!(report.read_complete);
    value
}

fn recorded(record: &MssqlBackupRecord, name: fn(&str) -> String) -> Value {
    let known = |text: &Option<String>| text.as_deref().map(name);
    match record {
        MssqlBackupRecord::AzureSqlDatabase(backup) => json!({
            "backup_type": backup.backup_type,
            "started_without_offset": backup.started_without_offset,
            "finished_without_offset": backup.finished_without_offset,
            "in_retention": backup.in_retention,
            "physical_database_name": name(&backup.physical_database_name),
            "logical_server_name": name(&backup.logical_server_name),
            "logical_database_name": name(&backup.logical_database_name),
        }),
        MssqlBackupRecord::Msdb(backup) => json!({
            "backup_set_id": backup.backup_set_id,
            "backup_type": backup.backup_type,
            "started_without_offset": backup.started_without_offset,
            "finished_without_offset": backup.finished_without_offset,
            "time_zone_quarter_hours": backup.time_zone_quarter_hours,
            "size_bytes": backup.size_bytes,
            "compressed_size_bytes": backup.compressed_size_bytes,
            "historical_initiator_user_name": known(&backup.initiator_user_name),
            "historical_server_name": known(&backup.server_name),
            "historical_machine_name": known(&backup.machine_name),
            "software": backup.software,
            "lsns": backup.lsns,
            "flags": backup.flags,
        }),
    }
}

#[cfg(test)]
mod tests;

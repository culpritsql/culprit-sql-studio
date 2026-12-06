//! Pure original change-feed context. Errors are retained cache rows, never unique events or exclusive causes.
use super::{MssqlChangeFeedData, MssqlChangeFeedObservation};
use crate::operations::change_capture::{
    ChangeCapturePoint, ChangeCaptureRead, ChangeCaptureRow, MssqlChangeCaptureFamily,
};
use culprit_model::{
    ErrorCode, Result, SourceState, StateSourceCoverage, format,
    i18n::Message,
    sections::change_capture::{ChangeCaptureEntry, ChangeCaptureEntryKind, ChangeCaptureField},
    t,
};
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct ChangeFeedReport {
    pub context: Option<NativeReadContext>,
    pub sources: Vec<StateSourceCoverage>,
    pub source_state: SourceState,
    pub read_complete: bool,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<ChangeCaptureEntry>,
}

pub fn explain(
    read: ChangeCaptureRead<'_>,
    rows: &[ChangeCaptureRow<'_, MssqlChangeFeedObservation>],
) -> Result<ChangeFeedReport> {
    let context = read.qualify(MssqlChangeCaptureFamily::ChangeFeed, rows, ChangeCapturePoint::ChangeFeed)?;
    let sources = read.sources;
    let complete = sources.iter().all(|source| matches!(source.state, SourceState::Collected | SourceState::Empty));
    let source_state = if !read.read_complete || !complete {
        if rows.is_empty() { SourceState::Unavailable } else { SourceState::Partial }
    } else {
        SourceState::Collected
    };
    let errors = rows.iter().filter(|row| matches!(row.point.data, MssqlChangeFeedData::Error(_))).count();
    let summary = if errors > 0 {
        t!("view.change_feed.summary.errors", count = format::digits(errors.to_string()))
    } else if source_state == SourceState::Collected {
        t!("view.change_feed.summary.recorded")
    } else {
        t!("view.change_feed.summary.unavailable")
    };
    let mut limitations = vec![
        t!("view.change_feed.limit.history"),
        t!("view.change_feed.limit.reset"),
        t!("view.change_feed.limit.clocks"),
        t!("view.change_feed.limit.delivery"),
    ];
    if !read.read_complete || source_state == SourceState::Partial {
        limitations.push(t!("view.change_feed.limit.partial"));
    }
    for source in sources {
        if let Some(stop) = source.stopped {
            limitations.push(stop.error().message)
        } else if let Some(code) = source.error_code {
            limitations.push(match code {
                ErrorCode::PermissionDenied => t!("view.change_feed.limit.permission"),
                ErrorCode::Unsupported => t!("view.change_feed.limit.unsupported"),
                _ => t!("view.change_feed.limit.failed"),
            })
        }
    }
    let mut unique = BTreeSet::new();
    limitations.retain(|value| unique.insert(value.clone()));
    let entries = rows
        .iter()
        .filter(|row| matches!(row.point.data, MssqlChangeFeedData::Error(_)))
        .chain(rows.iter().filter(|row| matches!(row.point.data, MssqlChangeFeedData::ScanSession(_))))
        .map(entry)
        .collect();
    Ok(ChangeFeedReport {
        context: Some(context),
        sources: sources.to_vec(),
        source_state,
        read_complete: read.read_complete,
        title: t!("view.change_feed.title"),
        summary,
        limitations,
        entries,
    })
}
fn entry(row: &ChangeCaptureRow<'_, MssqlChangeFeedObservation>) -> ChangeCaptureEntry {
    let point = row.point;
    let (kind, title, explanation, fields, investigation, verify) = match &point.data {
        MssqlChangeFeedData::Error(error) => (
            ChangeCaptureEntryKind::Error,
            t!("view.change_feed.entry.error", number = format::digits(error.error_number.to_string())),
            t!("view.change_feed.entry.error_context"),
            vec![
                field("session_id", t!("view.change_feed.field.scan_id"), Some(error.session_id.to_string())),
                field("source_task", t!("view.change_feed.field.task"), error.source_task.map(|v| v.to_string())),
                field("table_id", t!("view.change_feed.field.table"), error.table_id.map(|v| v.to_string())),
                field("table_group_id", t!("view.change_feed.field.table_group"), error.table_group_id.clone()),
                field(
                    "capture_phase_number",
                    t!("view.change_feed.field.phase"),
                    error.capture_phase_number.map(|v| v.to_string()),
                ),
                field("error_severity", t!("view.change_feed.field.severity"), Some(error.severity.to_string())),
                field("error_state", t!("view.change_feed.field.state"), Some(error.state.to_string())),
                field("entry_time", t!("view.change_feed.field.entered"), error.entered_without_offset.clone()),
                field("command_id", t!("view.change_feed.field.command"), error.command_id.map(|v| v.to_string())),
            ],
            t!("view.change_feed.error.investigate"),
            t!("view.change_feed.error.verify"),
        ),
        MssqlChangeFeedData::ScanSession(scan) => {
            let aggregate = scan.session_id == 0;
            (
                if aggregate { ChangeCaptureEntryKind::Aggregate } else { ChangeCaptureEntryKind::ScanSession },
                if aggregate {
                    t!("view.change_feed.entry.aggregate")
                } else {
                    t!("view.change_feed.entry.scan", id = format::digits(scan.session_id.to_string()))
                },
                if aggregate {
                    t!("view.change_feed.entry.aggregate_context")
                } else {
                    t!("view.change_feed.entry.scan_context")
                },
                vec![
                    field("batch_processing_phase", t!("view.change_feed.field.phase"), scan.native_phase.clone()),
                    field("start_time", t!("view.change_feed.field.started"), scan.started_without_offset.clone()),
                    field("end_time", t!("view.change_feed.field.ended"), scan.ended_without_offset.clone()),
                    field("tran_count", t!("view.change_feed.field.transactions"), scan.transactions.clone()),
                    field("error_count", t!("view.change_feed.field.errors"), scan.error_count.clone()),
                    field("latency", t!("view.change_feed.field.latency"), scan.latency_seconds.clone()),
                    field(
                        "schema_change_count",
                        t!("view.change_feed.field.schema_changes"),
                        scan.schema_changes.clone(),
                    ),
                    field("empty_scan_count", t!("view.change_feed.field.empty_scans"), scan.empty_scans.clone()),
                    field("duration", t!("view.change_feed.field.duration"), scan.duration_seconds.clone()),
                    field("log_record_count", t!("view.change_feed.field.records"), scan.log_records.clone()),
                    field("command_count", t!("view.change_feed.field.commands"), scan.commands.clone()),
                    field(
                        "failed_sessions_count",
                        t!("view.change_feed.field.failed_scans"),
                        scan.failed_sessions.clone(),
                    ),
                    field(
                        "currently_processed_commit_time",
                        t!("view.change_feed.field.commit"),
                        scan.processed_commit_without_offset.clone(),
                    ),
                ],
                t!("view.change_feed.scan.investigate"),
                t!("view.change_feed.scan.verify"),
            )
        }
        MssqlChangeFeedData::Availability(_) => unreachable!("availability is not an incident entry"),
    };
    ChangeCaptureEntry {
        source: row.source.to_string(),
        observation_key: row.key.to_owned(),
        kind,
        observed_at: point.observed_at.clone(),
        title,
        explanation,
        fields,
        investigation,
        verify,
    }
}
fn field(key: &str, label: String, value: Option<String>) -> ChangeCaptureField {
    ChangeCaptureField { key: key.into(), label, value }
}
pub fn unavailable(reason: &Message) -> ChangeFeedReport {
    ChangeFeedReport {
        context: None,
        sources: vec![],
        source_state: SourceState::Unavailable,
        read_complete: false,
        title: t!("view.change_feed.title"),
        summary: reason.render(),
        limitations: vec![t!("view.change_capture.history.original")],
        entries: vec![],
    }
}

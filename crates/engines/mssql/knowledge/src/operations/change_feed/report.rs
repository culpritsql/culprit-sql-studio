//! Pure original change-feed context. Errors are retained cache rows, never unique events or exclusive causes.
use super::{MssqlChangeFeedData, MssqlChangeFeedObservation};
use crate::{
    facts::snapshot::FactIn,
    operations::change_capture::{ChangeCapturePoint, ChangeCaptureRow, digits, lent_rows},
};
use culprit_model::{
    ErrorCode, Result, SourceState, format,
    i18n::{Message, MessageValue},
    message,
    sections::change_capture::{ChangeCaptureEntry, ChangeCaptureEntryKind, ChangeCaptureField},
    t,
};
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
use culprit_protocol::{own_rows::HostRow, saved_report::OwnRead};
use std::collections::BTreeSet;
pub type ChangeFeedReport =
    culprit_mssql_portable::reports::change_capture::ChangeFeedReport<culprit_protocol::NativeReadContext>;

pub fn explain<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<ChangeFeedReport> {
    let (context, rows) = lent_rows(read, MssqlChangeCaptureFamily::ChangeFeed, |point| match point {
        ChangeCapturePoint::ChangeFeed(sample) => Some(sample),
        _ => None,
    })?;
    let (sources, read_complete) = (read.declared, read.is_complete());
    let complete = sources.iter().all(|source| matches!(source.state, SourceState::Collected | SourceState::Empty));
    let source_state = if !read_complete || !complete {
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
    if !read_complete || source_state == SourceState::Partial {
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
        read_complete,
        title: super::REPORT_TITLE.display(),
        summary,
        limitations,
        entries,
    })
}
fn entry(row: &ChangeCaptureRow<'_, &MssqlChangeFeedObservation>) -> ChangeCaptureEntry {
    let point = row.point;
    let (kind, title, explanation, fields, investigation, verify) = match &point.data {
        MssqlChangeFeedData::Error(error) => (
            ChangeCaptureEntryKind::Error,
            message!("view.change_feed.entry.error", number = MessageValue::Digits(error.error_number.to_string())),
            message!("view.change_feed.entry.error_context"),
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
            message!("view.change_feed.error.investigate"),
            message!("view.change_feed.error.verify"),
        ),
        MssqlChangeFeedData::ScanSession(scan) => {
            let aggregate = scan.session_id == 0;
            (
                if aggregate { ChangeCaptureEntryKind::Aggregate } else { ChangeCaptureEntryKind::ScanSession },
                if aggregate {
                    message!("view.change_feed.entry.aggregate")
                } else {
                    message!("view.change_feed.entry.scan", id = MessageValue::Digits(scan.session_id.to_string()))
                },
                if aggregate {
                    message!("view.change_feed.entry.aggregate_context")
                } else {
                    message!("view.change_feed.entry.scan_context")
                },
                vec![
                    field("batch_processing_phase", t!("view.change_feed.field.phase"), scan.native_phase.clone()),
                    field("start_time", t!("view.change_feed.field.started"), scan.started_without_offset.clone()),
                    field("end_time", t!("view.change_feed.field.ended"), scan.ended_without_offset.clone()),
                    field("tran_count", t!("view.change_feed.field.transactions"), scan.transactions.map(digits)),
                    field("error_count", t!("view.change_feed.field.errors"), scan.error_count.map(digits)),
                    field("latency", t!("view.change_feed.field.latency"), scan.latency_seconds.map(digits)),
                    field(
                        "schema_change_count",
                        t!("view.change_feed.field.schema_changes"),
                        scan.schema_changes.map(digits),
                    ),
                    field("empty_scan_count", t!("view.change_feed.field.empty_scans"), scan.empty_scans.map(digits)),
                    field("duration", t!("view.change_feed.field.duration"), scan.duration_seconds.map(digits)),
                    field("log_record_count", t!("view.change_feed.field.records"), scan.log_records.map(digits)),
                    field("command_count", t!("view.change_feed.field.commands"), scan.commands.map(digits)),
                    field(
                        "failed_sessions_count",
                        t!("view.change_feed.field.failed_scans"),
                        scan.failed_sessions.map(digits),
                    ),
                    field(
                        "currently_processed_commit_time",
                        t!("view.change_feed.field.commit"),
                        scan.processed_commit_without_offset.clone(),
                    ),
                ],
                message!("view.change_feed.scan.investigate"),
                message!("view.change_feed.scan.verify"),
            )
        }
        MssqlChangeFeedData::Availability(_) => unreachable!("availability is not an incident entry"),
    };
    ChangeCaptureEntry {
        source: row.source.to_string(),
        observation_key: row.key.to_owned(),
        kind,
        observed_at: point.observed_at.clone(),
        title: title.into(),
        explanation: explanation.into(),
        fields,
        investigation: investigation.into(),
        verify: verify.into(),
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
        title: super::REPORT_TITLE.display(),
        summary: reason.render(),
        limitations: vec![t!("view.change_capture.history.original")],
        entries: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        operations::reads::change_feed::{fixture::scan_row, scans},
        row::{Val, replace},
        session::scripted::FakeRead,
        test_support::request_memory,
    };

    /// Session zero is the sum of the sessions before it. Shown as a scan, it would look like the slowest one.
    #[tokio::test]
    async fn the_running_total_is_not_shown_as_a_scan() {
        let rows = vec![scan_row(), replace(&scan_row(), &[("session_id", Val::Int(12))])];
        let mut server = FakeRead::new(vec![Ok(rows)]);
        let shown: Vec<_> = scans(&mut server, 5, 33)
            .await
            .unwrap()
            .points
            .into_iter()
            .zip(1..)
            .map(|(point, position)| {
                let point = point.bind(&request_memory::context(), position);
                let shown = entry(&ChangeCaptureRow { source: point.source(), key: "key", point: &point });
                (shown.kind, shown.title.to_string(), shown.explanation.to_string())
            })
            .collect();
        assert_eq!(
            shown,
            [
                (
                    ChangeCaptureEntryKind::Aggregate,
                    t!("view.change_feed.entry.aggregate"),
                    t!("view.change_feed.entry.aggregate_context"),
                ),
                (
                    ChangeCaptureEntryKind::ScanSession,
                    t!("view.change_feed.entry.scan", id = format::digits("12".to_string())),
                    t!("view.change_feed.entry.scan_context"),
                ),
            ]
        );
    }
}

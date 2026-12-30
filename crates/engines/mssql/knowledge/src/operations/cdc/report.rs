//! One pure interpretation of original CDC snapshots. No event deduplication, cross-capture delta or health zero.
use super::{MssqlCdcData, MssqlCdcObservation};
use crate::{
    facts::snapshot::FactIn,
    operations::change_capture::{ChangeCapturePoint, ChangeCaptureRow, digits, lent_rows},
    operations::reads::cdc::ChangeDataCapture,
    reads::DeclaredRecipe as _,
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

pub type CdcReport = culprit_mssql_portable::reports::change_capture::CdcReport<culprit_protocol::NativeReadContext>;

pub fn explain<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<CdcReport> {
    let (context, rows) = lent_rows(read, MssqlChangeCaptureFamily::Cdc, |point| match point {
        ChangeCapturePoint::Cdc(sample) => Some(sample),
        _ => None,
    })?;
    let (sources, read_complete) = (read.declared, read.is_complete());
    let status = rows.iter().find_map(|row| match &row.point.data {
        MssqlCdcData::Status(status) => Some(status),
        _ => None,
    });
    let enabled = status.and_then(|status| status.enabled);
    let errors = rows.iter().filter(|row| matches!(row.point.data, MssqlCdcData::Error(_))).count();
    let native_complete = sources
        .iter()
        .all(|source| matches!(source.state, SourceState::Collected | SourceState::Empty | SourceState::NotApplicable));
    let source_state = if !read_complete || !native_complete {
        if rows.is_empty() { SourceState::Unavailable } else { SourceState::Partial }
    } else {
        SourceState::Collected
    };
    let summary = if errors > 0 {
        t!("view.cdc.summary.errors", count = format::digits(errors.to_string()))
    } else if enabled == Some(false) {
        t!("view.cdc.summary.disabled")
    } else if source_state == SourceState::Collected {
        t!("view.cdc.summary.recorded")
    } else {
        t!("view.cdc.summary.unavailable")
    };
    let mut limitations = vec![t!("view.cdc.limit.snapshot"), t!("view.cdc.limit.reset"), t!("view.cdc.limit.clocks")];
    if source_state == SourceState::Partial || !read_complete {
        limitations.push(t!("view.cdc.limit.partial"));
    }
    if context.database_writable == Some(false) {
        limitations
            .extend(ChangeDataCapture::RECIPE.on_standby.lacks().map(|words| culprit_model::i18n::t(words, &[])));
    }
    for source in sources {
        if let Some(stop) = source.stopped {
            limitations.push(stop.error().message);
        } else if let Some(code) = source.error_code {
            limitations.push(match code {
                ErrorCode::PermissionDenied => match status {
                    Some(status) => t!("view.cdc.limit.permission", permission = status.permission.native_name()),
                    None => t!("view.cdc.limit.permission_unknown"),
                },
                ErrorCode::Unsupported => t!("view.cdc.limit.unsupported"),
                _ => t!("view.cdc.limit.failed"),
            });
        }
    }
    let mut unique = BTreeSet::new();
    limitations.retain(|value| unique.insert(value.clone()));
    let entries = rows
        .iter()
        .filter(|row| matches!(row.point.data, MssqlCdcData::Error(_)))
        .chain(rows.iter().filter(|row| matches!(row.point.data, MssqlCdcData::ScanSession(_))))
        .map(entry)
        .collect();
    Ok(CdcReport {
        context: Some(context),
        sources: sources.to_vec(),
        source_state,
        read_complete,
        enabled,
        title: super::REPORT_TITLE.display(),
        summary,
        limitations,
        entries,
    })
}
fn entry(row: &ChangeCaptureRow<'_, &MssqlCdcObservation>) -> ChangeCaptureEntry {
    let point = row.point;
    let (kind, title, explanation, fields, investigation, verify) = match &point.data {
        MssqlCdcData::Error(error) => (
            ChangeCaptureEntryKind::Error,
            message!("view.cdc.entry.error", number = MessageValue::Digits(error.error_number.to_string())),
            message!("view.cdc.entry.error_context"),
            vec![
                field("session_id", t!("view.cdc.field.scan_id"), Some(error.session_id.to_string())),
                field("phase_number", t!("view.cdc.field.phase"), error.phase_number.map(|value| value.to_string())),
                field("error_severity", t!("view.cdc.field.severity"), Some(error.severity.to_string())),
                field("error_state", t!("view.cdc.field.error_state"), Some(error.state.to_string())),
                field("entry_time", t!("view.cdc.field.entered"), error.entered_without_offset.clone()),
            ],
            message!("view.cdc.error.investigate"),
            message!("view.cdc.error.verify"),
        ),
        MssqlCdcData::ScanSession(scan) => {
            let aggregate = scan.session_id == 0;
            (
                if aggregate { ChangeCaptureEntryKind::Aggregate } else { ChangeCaptureEntryKind::ScanSession },
                if aggregate {
                    message!("view.cdc.entry.aggregate")
                } else {
                    message!("view.cdc.entry.scan", id = MessageValue::Digits(scan.session_id.to_string()))
                },
                if aggregate {
                    message!("view.cdc.entry.aggregate_context")
                } else {
                    message!("view.cdc.entry.scan_context")
                },
                vec![
                    field("scan_phase", t!("view.cdc.field.phase"), scan.native_phase.clone()),
                    field("start_time", t!("view.cdc.field.started"), scan.started_without_offset.clone()),
                    field("end_time", t!("view.cdc.field.ended"), scan.ended_without_offset.clone()),
                    field("tran_count", t!("view.cdc.field.transactions"), scan.transactions.map(digits)),
                    field("log_record_count", t!("view.cdc.field.records"), scan.log_records.map(digits)),
                    field("error_count", t!("view.cdc.field.errors"), scan.error_count.map(digits)),
                    field("latency", t!("view.cdc.field.latency"), scan.latency_seconds.map(digits)),
                    field(
                        "last_commit_cdc_time",
                        t!("view.cdc.field.last_commit"),
                        scan.last_cdc_commit_without_offset.clone(),
                    ),
                ],
                message!("view.cdc.scan.investigate"),
                message!("view.cdc.scan.verify"),
            )
        }
        MssqlCdcData::Status(_) => unreachable!("only native error and scan variants render entries"),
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
pub fn unavailable(reason: &Message) -> CdcReport {
    CdcReport {
        context: None,
        sources: vec![],
        source_state: SourceState::Unavailable,
        read_complete: false,
        enabled: None,
        title: super::REPORT_TITLE.display(),
        summary: reason.render(),
        limitations: vec![t!("view.change_capture.history.original")],
        entries: vec![],
    }
}

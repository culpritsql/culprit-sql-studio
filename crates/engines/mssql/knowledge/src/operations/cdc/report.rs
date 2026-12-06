//! One pure interpretation of original CDC snapshots. No event deduplication, cross-capture delta or health zero.
use super::{MssqlCdcData, MssqlCdcObservation};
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
pub struct CdcReport {
    pub context: Option<NativeReadContext>,
    pub sources: Vec<StateSourceCoverage>,
    pub source_state: SourceState,
    pub read_complete: bool,
    pub enabled: Option<bool>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<ChangeCaptureEntry>,
}

pub fn explain(read: ChangeCaptureRead<'_>, rows: &[ChangeCaptureRow<'_, MssqlCdcObservation>]) -> Result<CdcReport> {
    let context = read.qualify(MssqlChangeCaptureFamily::Cdc, rows, ChangeCapturePoint::Cdc)?;
    let sources = read.sources;
    let status = rows.iter().find_map(|row| match &row.point.data {
        MssqlCdcData::Status(status) => Some(status),
        _ => None,
    });
    let enabled = status.and_then(|status| status.enabled);
    let errors = rows.iter().filter(|row| matches!(row.point.data, MssqlCdcData::Error(_))).count();
    let native_complete = sources
        .iter()
        .all(|source| matches!(source.state, SourceState::Collected | SourceState::Empty | SourceState::NotApplicable));
    let source_state = if !read.read_complete || !native_complete {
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
    if source_state == SourceState::Partial || !read.read_complete {
        limitations.push(t!("view.cdc.limit.partial"));
    }
    if context.database_writable == Some(false) {
        limitations.push(t!("view.cdc.limit.read_only"));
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
        read_complete: read.read_complete,
        enabled,
        title: t!("view.cdc.title"),
        summary,
        limitations,
        entries,
    })
}
fn entry(row: &ChangeCaptureRow<'_, MssqlCdcObservation>) -> ChangeCaptureEntry {
    let point = row.point;
    let (kind, title, explanation, fields, investigation, verify) = match &point.data {
        MssqlCdcData::Error(error) => (
            ChangeCaptureEntryKind::Error,
            t!("view.cdc.entry.error", number = format::digits(error.error_number.to_string())),
            t!("view.cdc.entry.error_context"),
            vec![
                field("session_id", t!("view.cdc.field.scan_id"), Some(error.session_id.to_string())),
                field("phase_number", t!("view.cdc.field.phase"), error.phase_number.map(|value| value.to_string())),
                field("error_severity", t!("view.cdc.field.severity"), Some(error.severity.to_string())),
                field("error_state", t!("view.cdc.field.error_state"), Some(error.state.to_string())),
                field("entry_time", t!("view.cdc.field.entered"), error.entered_without_offset.clone()),
            ],
            t!("view.cdc.error.investigate"),
            t!("view.cdc.error.verify"),
        ),
        MssqlCdcData::ScanSession(scan) => {
            let aggregate = scan.session_id == 0;
            (
                if aggregate { ChangeCaptureEntryKind::Aggregate } else { ChangeCaptureEntryKind::ScanSession },
                if aggregate {
                    t!("view.cdc.entry.aggregate")
                } else {
                    t!("view.cdc.entry.scan", id = format::digits(scan.session_id.to_string()))
                },
                if aggregate { t!("view.cdc.entry.aggregate_context") } else { t!("view.cdc.entry.scan_context") },
                vec![
                    field("scan_phase", t!("view.cdc.field.phase"), scan.native_phase.clone()),
                    field("start_time", t!("view.cdc.field.started"), scan.started_without_offset.clone()),
                    field("end_time", t!("view.cdc.field.ended"), scan.ended_without_offset.clone()),
                    field(
                        "tran_count",
                        t!("view.cdc.field.transactions"),
                        scan.transactions.clone().map(format::digits),
                    ),
                    field(
                        "log_record_count",
                        t!("view.cdc.field.records"),
                        scan.log_records.clone().map(format::digits),
                    ),
                    field("error_count", t!("view.cdc.field.errors"), scan.error_count.clone().map(format::digits)),
                    field("latency", t!("view.cdc.field.latency"), scan.latency_seconds.clone().map(format::digits)),
                    field(
                        "last_commit_cdc_time",
                        t!("view.cdc.field.last_commit"),
                        scan.last_cdc_commit_without_offset.clone(),
                    ),
                ],
                t!("view.cdc.scan.investigate"),
                t!("view.cdc.scan.verify"),
            )
        }
        MssqlCdcData::Status(_) => unreachable!("only native error and scan variants render entries"),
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
pub fn unavailable(reason: &Message) -> CdcReport {
    CdcReport {
        context: None,
        sources: vec![],
        source_state: SourceState::Unavailable,
        read_complete: false,
        enabled: None,
        title: t!("view.cdc.title"),
        summary: reason.render(),
        limitations: vec![t!("view.change_capture.history.original")],
        entries: vec![],
    }
}

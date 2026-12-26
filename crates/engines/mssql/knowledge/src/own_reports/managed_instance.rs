//! What a managed instance used of its own limits, only from the history that its server keeps and never from the current
//! reading: from a scan that keeps a whole capture, from one saved capture, and as text and JSON.
use super::MssqlReport;
use crate::{
    facts::{
        MssqlFact,
        scan::{self, OwnScan, SourceOf},
        snapshot::OwnSource,
    },
    resources::managed_instance::{MssqlManagedInstanceResourceSample, recorded_history, report::unavailable},
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext},
    presentation::{
        statement::bounded_text,
        work_summary::{SourceQualification, Summary, append_remaining_limitations, render_summary},
    },
};
use culprit_model::{
    Result, SourceState, disclosure::SqlDisclosure, error_detail::DeliveryProblem, format, locate_error, message, t,
    without_secrets,
};
use culprit_mssql_portable::reports::managed_instance::{ManagedInstanceResourceField, ManagedInstanceResourceReport};
use culprit_protocol::{
    capture_history::RecordedRead,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead},
    own_scan::ScanFacts,
    saved_report::SavedHistory,
    scan_places,
};
use serde_json::{Value, json};

const INTERVAL_LIMIT: usize = 3;
const FIELD_LIMIT: usize = 11;
const LIMITATION_LIMIT: usize = 8;
const TEXT_LIMIT: usize = 1024;

/// Samples of the history, as a scan keeps them.
pub(super) type History<Source> = CapturedSnapshotRead<Source, MssqlManagedInstanceResourceSample>;

pub(super) fn scanned<Scan: OwnScan>(_: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport>
where
    SourceOf<Scan>:
        CapturedPopulation<MssqlManagedInstanceResourceSample, Record: From<MssqlManagedInstanceResourceSample>>,
{
    let report = scan::managed_instance_resources(scan).map(|original| match original {
        RecordedRead::Captured { read } => {
            replayed(read).unwrap_or_else(|_| unavailable(&message!("view.mi_resources.invalid")))
        }
        RecordedRead::Unavailable { reason } => unavailable(reason),
    });
    // One that doesn't hold up says so itself.
    Explained::from(report.map(|report| Ok(MssqlReport::ManagedInstanceResources(Box::new(report)))))
}

fn replayed<Source>(read: &History<Source>) -> Result<ManagedInstanceResourceReport>
where
    Source: OwnSource
        + CapturedPopulation<MssqlManagedInstanceResourceSample, Record: From<MssqlManagedInstanceResourceSample>>,
{
    let rows = read.verified_population()?.into_rows();
    Ok(recorded_history(&read.description)?.intervals(rows, read.read_complete)?.explain())
}

pub(super) fn saved<Request, Source, Row>(
    history: &SavedHistory<'_, MssqlFact<Request, Source, Row>, MssqlManagedInstanceResourceSample>,
) -> Result<MssqlReport> {
    let MssqlFact::MssqlManagedInstanceResourcesScope(scope) = history.scope else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    let intervals = scope.intervals(history.rows.iter().copied(), history.complete)?;
    Ok(MssqlReport::ManagedInstanceResources(Box::new(intervals.explain())))
}

/// A scan has one history. The same capture again changes nothing, and another one never takes its place.
pub(super) fn keep<Request, Source, Row, Scan>(scan: &mut Scan, read: Box<History<Source>>) -> Result<()>
where
    Source: PartialEq,
    Scan: ScanFacts<MssqlFact<Request, Source, Row>>,
{
    let original = RecordedRead::Captured { read };
    match scan.place(scan_places!(@place MssqlFact ManagedInstanceResources))? {
        Some(MssqlFact::ManagedInstanceResources(saved)) if **saved == original => Ok(()),
        Some(_) => Err(DeliveryProblem::Conflict.error()),
        None => scan.fill(
            scan_places!(@place MssqlFact ManagedInstanceResources),
            Some(MssqlFact::ManagedInstanceResources(Box::new(original))),
        ),
    }
}

pub(super) fn text(report: &ManagedInstanceResourceReport) -> String {
    let (title, summary) = (line(&report.title), line(&report.summary));
    let limitations: Vec<_> = report.limitations.iter().take(LIMITATION_LIMIT).map(|value| line(value)).collect();
    let summary = Summary {
        title: &title,
        summary: &summary,
        source: SourceQualification::Single { state: Some(report.source_state), reason: None },
        limitations: &limitations,
    };
    let mut text = render_summary(summary, |output| {
        for line in details(report) {
            output.push('\n');
            output.push_str(&line);
        }
    });
    append_remaining_limitations(&mut text, &limitations);
    text
}

/// One line of a terminal: bounded, and nothing in it can move the cursor.
fn line(value: &str) -> String {
    format::escaped_preview(value, TEXT_LIMIT).text
}

fn details(report: &ManagedInstanceResourceReport) -> Vec<String> {
    let mut lines = Vec::new();
    if let (Some(from), Some(until)) = (&report.from, &report.until) {
        lines.push(t!("view.mi_resources.window", from = line(from), until = line(until)));
    }
    if let Some(at) = &report.observed_at {
        lines.push(t!("view.mi_resources.observed", at = line(at)));
    }
    for interval in report.intervals.iter().filter(|_| was_read(report)).take(INTERVAL_LIMIT) {
        let (from, until) = (line(&interval.started_at), line(&interval.ended_at));
        lines.push(t!("view.mi_resources.interval", from = from, until = until));
        lines.extend(interval.fields.iter().take(FIELD_LIMIT).map(|field| {
            let value = field.value.as_deref().or(field.missing_reason.as_deref()).map(line);
            let value = value.unwrap_or_else(|| t!("ui.memory_failures.not_reported"));
            t!("evidence.cli.replication_field", label = line(&field.label), value = value)
        }));
    }
    lines.extend([line(&report.investigation), line(&report.verify)]);
    lines
}

fn was_read(report: &ManagedInstanceResourceReport) -> bool {
    matches!(report.source_state, SourceState::Collected | SourceState::Partial)
}

pub(super) fn shown(report: &ManagedInstanceResourceReport, policy: SqlDisclosure) -> Value {
    value(report, Some(policy))
}

pub(super) fn local(report: &MssqlReport, policy: Option<SqlDisclosure>) -> Result<Value> {
    let MssqlReport::ManagedInstanceResources(report) = report else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    Ok(value(report, policy))
}

/// Only the history and what was recorded about it. Which member and process answered stays private.
fn value(report: &ManagedInstanceResourceReport, policy: Option<SqlDisclosure>) -> Value {
    let optional = |value: &Option<String>| value.as_deref().map(short);
    let intervals = report.intervals.iter().filter(|_| was_read(report)).take(INTERVAL_LIMIT).map(|interval| {
        let fields = interval.fields.iter().take(FIELD_LIMIT).map(|entry| field(entry, policy));
        json!({
            "started_at": short(&interval.started_at),
            "ended_at": short(&interval.ended_at),
            "fields": fields.collect::<Vec<_>>(),
        })
    });
    json!({
        "title": short(&report.title),
        "summary": short(&report.summary),
        "scope": "shared-instance-history",
        "source_state": report.source_state,
        "read_complete": report.read_complete,
        "from": optional(&report.from),
        "until": optional(&report.until),
        "observed_at": optional(&report.observed_at),
        "native_source": report.native_source.as_ref().map(|source| json!({
            "source": short(&source.source),
            "state": source.state,
            "records": source.records,
            "complete_scope": source.complete_scope,
            "error_code": source.error_code,
            "stopped": source.stopped,
        })),
        "layout": report.layout,
        "native_rows": report.native_rows,
        "recorded_rows": report.recorded_rows,
        "observed_rows": report.observed_rows,
        "intervals_limited": report.intervals.len() > INTERVAL_LIMIT,
        "intervals": intervals.collect::<Vec<_>>(),
        "limitations": report.limitations.iter().take(LIMITATION_LIMIT).map(|value| short(value)).collect::<Vec<_>>(),
        "investigation": short(&report.investigation),
        "verify": short(&report.verify),
    })
}

fn field(field: &ManagedInstanceResourceField, policy: Option<SqlDisclosure>) -> Value {
    // A number, or the name of the instance, its tier or its hardware.
    let measured = |value: &Option<String>| value.as_deref().map(|value| short(&without_secrets(value)));
    let missing = field.missing_reason.as_ref().map(|reason| match policy {
        Some(policy) => short(&policy.report_text(reason)),
        None => short(reason),
    });
    json!({
        "key": short(&field.key),
        "label": short(&field.label),
        "availability": field.availability,
        "native_value": measured(&field.native_value),
        "value": measured(&field.value),
        "missing_reason": missing,
    })
}

fn short(value: &str) -> String {
    bounded_text(value, TEXT_LIMIT)
}

#[cfg(test)]
mod tests;

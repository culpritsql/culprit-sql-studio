//! Both ways in which SQL Server passes changes on: from a scan that keeps whole captures, from one saved capture, and as
//! text and JSON. The two reports differ in their rows and their words, and in nothing else.
use super::{MssqlReport, count, replayed};
use crate::dataset::MssqlDataset;
use crate::{
    facts::{
        scan::{self, OwnScan},
        snapshot::FactIn,
    },
    operations::{
        cdc::{self, CdcReport},
        change_feed::{self, ChangeFeedReport},
    },
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext, only},
    presentation::{
        entries::{ENTRY_LIMIT, summary},
        statement,
        text::BRIEF_FINDING_LIMIT,
        work_summary::{SourceQualification, Summary, append_remaining_limitations, native_work_summary},
    },
};
use culprit_model::{
    Result, SourceState, StateSourceCoverage,
    disclosure::SqlDisclosure,
    i18n::Message,
    message,
    sections::change_capture::{ChangeCaptureEntry, ChangeCaptureField},
    t, without_secrets,
};
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
use culprit_protocol::{
    DatasetFields, NativeReadContext,
    capture_history::OperationalReceipt,
    captured_snapshot::CapturedSnapshotRead,
    own_rows::HostRow,
    own_scan::{RowOf, ScanFacts},
    saved_report::{LendsRead, OwnRead, SavedRows},
};
use serde_json::{Value, json};

/// How many fields of an entry the brief text shows, and how many the JSON does.
const TEXT_FIELDS: usize = 5;
const JSON_FIELDS: usize = 8;

/// The rows and the words of one of the two reports.
pub(super) trait ChangeReport: Sized {
    const FAMILY: MssqlChangeCaptureFamily;
    const DATASET: MssqlDataset;
    /// A scan can keep several captures. One saved capture is a list of one.
    const LIST: fn(Vec<Self>) -> MssqlReport;

    fn explain<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<Self>;
    fn unavailable(reason: &Message) -> Self;
    fn of(report: &MssqlReport) -> Option<&[Self]>;
    fn view(&self) -> ChangeReportView<'_>;
}

impl ChangeReport for CdcReport {
    const FAMILY: MssqlChangeCaptureFamily = MssqlChangeCaptureFamily::Cdc;
    const DATASET: MssqlDataset = MssqlDataset::Cdc;
    const LIST: fn(Vec<Self>) -> MssqlReport = MssqlReport::Cdc;

    fn explain<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<Self> {
        cdc::explain(read)
    }

    fn unavailable(reason: &Message) -> Self {
        cdc::unavailable(reason)
    }

    fn of(report: &MssqlReport) -> Option<&[Self]> {
        if let MssqlReport::Cdc(reports) = report { Some(reports) } else { None }
    }

    fn view(&self) -> ChangeReportView<'_> {
        ChangeReportView {
            title: &self.title,
            summary: &self.summary,
            source_state: self.source_state,
            sources: &self.sources,
            read_complete: self.read_complete,
            context: self.context.as_ref(),
            limitations: &self.limitations,
            entries: &self.entries,
            enabled: Some(self.enabled),
        }
    }
}

impl ChangeReport for ChangeFeedReport {
    const FAMILY: MssqlChangeCaptureFamily = MssqlChangeCaptureFamily::ChangeFeed;
    const DATASET: MssqlDataset = MssqlDataset::ChangeFeed;
    const LIST: fn(Vec<Self>) -> MssqlReport = MssqlReport::ChangeFeed;

    fn explain<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<Self> {
        change_feed::explain(read)
    }

    fn unavailable(reason: &Message) -> Self {
        change_feed::unavailable(reason)
    }

    fn of(report: &MssqlReport) -> Option<&[Self]> {
        if let MssqlReport::ChangeFeed(reports) = report { Some(reports) } else { None }
    }

    fn view(&self) -> ChangeReportView<'_> {
        ChangeReportView {
            title: &self.title,
            summary: &self.summary,
            source_state: self.source_state,
            sources: &self.sources,
            read_complete: self.read_complete,
            context: self.context.as_ref(),
            limitations: &self.limitations,
            entries: &self.entries,
            enabled: None,
        }
    }
}

/// What both reports say.
pub(super) struct ChangeReportView<'a> {
    title: &'a str,
    summary: &'a str,
    source_state: SourceState,
    sources: &'a [StateSourceCoverage],
    read_complete: bool,
    context: Option<&'a NativeReadContext>,
    limitations: &'a [String],
    entries: &'a [ChangeCaptureEntry],
    /// Whether the database says that the feature is on. `None` for the one that has no such switch.
    enabled: Option<Option<bool>>,
}

pub(super) fn scanned<Report: ChangeReport, Scan: OwnScan>(
    _: &ReportContext<'_>,
    scan: &Scan,
) -> Explained<MssqlReport> {
    let reports = replayed::<Scan, _>(
        scan::change_capture_originals(scan, Report::FAMILY),
        |read| Report::explain::<RowOf<Scan>>(&read.lend_read(DatasetFields::Native(Report::DATASET))?),
        Report::unavailable,
        message!("view.change_capture.history.invalid"),
        |shown, total| message!("view.change_capture.history.limited", shown = count(shown), total = count(total)),
    );
    Explained::parts(reports, Report::LIST)
}

pub(super) fn saved<Report: ChangeReport, Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    Ok(Report::LIST(vec![Report::explain(read)?]))
}

/// Both histories of a scan have one place together, and each of them has its own limit there.
pub(super) fn keep<Report: ChangeReport, Row, Scan>(
    scan: &mut Scan,
    read: Box<CapturedSnapshotRead<Row::Source, Row>>,
) -> Result<()>
where
    Row: HostRow,
    Scan: ScanFacts<FactIn<Row>>,
    CapturedSnapshotRead<Row::Source, Row>: OperationalReceipt<NativeDataset: From<MssqlDataset> + PartialEq>,
{
    scan::append_change_capture(scan, Report::FAMILY, read)
}

pub(super) fn text(report: &impl ChangeReport) -> String {
    let report = report.view();
    let mut text = native_work_summary(
        Summary {
            title: report.title,
            summary: report.summary,
            source: SourceQualification::Single { state: Some(report.source_state), reason: None },
            limitations: report.limitations,
        },
        report.entries.iter().take(BRIEF_FINDING_LIMIT).map(|entry| {
            let mut details = vec![entry.explanation.to_string()];
            details.extend(entry.presented(TEXT_FIELDS).fields.iter().map(measured));
            details.extend([entry.investigation.to_string(), entry.verify.to_string()]);
            (entry.title.as_str(), details)
        }),
    );
    if let Some(context) = report.context {
        text.push('\n');
        text.push_str(&t!("view.wait_counters.bounds", from = &context.observed_from, until = &context.observed_until));
    }
    append_remaining_limitations(&mut text, report.limitations);
    text
}

fn measured(field: &ChangeCaptureField) -> String {
    let value = field.value.as_deref().map(statement::preview);
    t!(
        "view.counter_ratios.cli.metric",
        label = &field.label,
        value = value.unwrap_or_else(|| t!("view.wait_counters.unknown"))
    )
}

pub(super) fn shown(report: &impl ChangeReport, policy: SqlDisclosure) -> Value {
    let report = report.view();
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let entry = entry.presented(JSON_FIELDS);
        // The fields hold IDs, counts, clocks and the engine's word for a phase.
        let fields = entry.fields.iter().map(|field| {
            json!({"key": field.key, "label": field.label, "value": field.value.as_deref().map(without_secrets)})
        });
        json!({
            "title": policy.report_text(entry.title),
            "explanation": policy.report_text(entry.explanation),
            "kind": entry.kind,
            "observed_at": entry.observed_at,
            "fields_available": entry.fields_available,
            "fields": fields.collect::<Vec<_>>(),
            "investigation": policy.report_text(entry.investigation),
            "verify": policy.report_text(entry.verify),
        })
    });
    let entries = entries.collect::<Vec<_>>();
    let bounds = report.context.map(|read| json!({"from": read.observed_from, "until": read.observed_until}));
    json!({
        "title": report.title,
        "summary": report.summary,
        "source_state": report.source_state,
        "sources": report.sources,
        "read_complete": report.read_complete,
        "limitations": report.limitations,
        "entries_available": report.entries.len(),
        "entries_presented": entries.len(),
        "entries_omitted": report.entries.len() - entries.len(),
        "entries": entries,
        "historical_context": true,
        "original_read_bounds": bounds,
    })
}

pub(super) fn local<Report: ChangeReport, Row: HostRow>(
    report: &MssqlReport,
    rows: &dyn SavedRows<FactIn<Row>>,
    _: Option<SqlDisclosure>,
) -> Result<Value> {
    let report = only(Report::of(report).unwrap_or_default())?.view();
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let entry = entry.presented(JSON_FIELDS);
        let mut value = json!(entry);
        value["reference"] = json!(rows.reference(entry.observation_key));
        value["fields_omitted"] = json!(entry.fields_available - entry.fields.len());
        value
    });
    let mut value = summary(
        report.title,
        report.summary,
        Some(report.source_state),
        None,
        report.limitations,
        report.entries.len(),
        entries.collect(),
    );
    value["read_complete"] = json!(report.read_complete);
    if let Some(enabled) = report.enabled {
        value["enabled"] = json!(enabled);
    }
    Ok(value)
}

#[cfg(test)]
mod tests;

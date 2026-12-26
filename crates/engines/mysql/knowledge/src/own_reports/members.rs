//! What a server said about its group: from a scan that keeps whole captures, from one saved capture, and as text and
//! JSON. The two reports differ in their rows and their words, and in nothing else.

use super::MysqlReport;
use crate::{
    capture_dataset::MysqlCaptureDataset,
    facts::MysqlFact,
    galera::{MARIADB_GALERA_SOURCE, MariadbGaleraMetadata, MariadbGaleraPoint},
    group_replication::{MYSQL_GROUP_REPLICATION_SOURCE, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint},
    invalid,
    reads::sources::CLUSTER_HEALTH,
    replication_reports::{
        MemberRead, MemberReportSurface, MemberReportView, MemberRow,
        galera::{self, GaleraReport},
        group_replication::{self, GroupReplicationReport},
    },
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext, only},
    presentation::{
        entries::ENTRY_LIMIT,
        mask::{mask_replication_field, mask_source_outcome},
        statement,
        work_summary::{SourceQualification, Summary, append_remaining_limitations, native_work_summary},
    },
};
use culprit_model::{
    MeasurementScope, Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, i18n::Message, locate_error,
    replication::ReplicationField, t,
};
use culprit_protocol::{
    DatasetFields,
    capture_history::{self, RecordedRead, SavedCapture},
    own_scan::{SavedReads, ScanFacts},
    saved_report::{LendsRead, OwnRead, SavedRows},
};
use serde_json::{Value, json};

/// The rows and the words of one of the two reports.
pub(super) trait MemberReport: Sized {
    type Metadata: 'static;
    type Point: 'static;
    const DATASET: MysqlCaptureDataset;
    /// What a read of these rows calls itself.
    const SOURCE: &'static str;
    /// The name under which a scan keeps a whole capture.
    const IN_A_SCAN: &'static str;
    /// A scan can keep several captures. One saved capture is a list of one.
    const LIST: fn(Vec<Self>) -> MysqlReport;

    fn recorded<Row, Read, Focus>(fact: &MysqlFact<Row, Read, Focus>) -> Option<&RecordedRead<Read>>;
    fn hold<Row, Read, Focus>(read: RecordedRead<Read>) -> MysqlFact<Row, Read, Focus>;
    fn metadata<Row, Read, Focus>(scope: &MysqlFact<Row, Read, Focus>) -> Option<&Self::Metadata>;
    fn point<Row, Read, Focus>(row: &MysqlFact<Row, Read, Focus>) -> Option<&Self::Point>;

    fn explain(read: MemberRead<'_, Self::Metadata, Self::Point>) -> Result<Self>;
    fn unavailable(reason: &Message) -> Self;
    fn invalid_original() -> Message;
    fn presentation_limited(shown: usize, total: usize) -> Message;
    fn view(&self) -> MemberReportView<'_>;
}

impl MemberReport for GroupReplicationReport {
    type Metadata = MysqlGroupReplicationMetadata;
    type Point = MysqlGroupReplicationPoint;
    const DATASET: MysqlCaptureDataset = MysqlCaptureDataset::GroupReplication;
    const SOURCE: &'static str = MYSQL_GROUP_REPLICATION_SOURCE;
    const IN_A_SCAN: &'static str = MYSQL_GROUP_REPLICATION_SOURCE;
    const LIST: fn(Vec<Self>) -> MysqlReport = MysqlReport::GroupReplication;

    fn recorded<Row, Read, Focus>(fact: &MysqlFact<Row, Read, Focus>) -> Option<&RecordedRead<Read>> {
        if let MysqlFact::GroupReplication(read) = fact { Some(read) } else { None }
    }

    fn hold<Row, Read, Focus>(read: RecordedRead<Read>) -> MysqlFact<Row, Read, Focus> {
        MysqlFact::GroupReplication(read)
    }

    fn metadata<Row, Read, Focus>(scope: &MysqlFact<Row, Read, Focus>) -> Option<&Self::Metadata> {
        if let MysqlFact::GroupReplicationScope { metadata } = scope { Some(metadata) } else { None }
    }

    fn point<Row, Read, Focus>(row: &MysqlFact<Row, Read, Focus>) -> Option<&Self::Point> {
        if let MysqlFact::MysqlGroupReplication(point) = row { Some(point) } else { None }
    }

    fn explain(read: MemberRead<'_, Self::Metadata, Self::Point>) -> Result<Self> {
        group_replication::explain(read)
    }

    fn unavailable(reason: &Message) -> Self {
        group_replication::unavailable(reason)
    }

    fn invalid_original() -> Message {
        group_replication::invalid_original()
    }

    fn presentation_limited(shown: usize, total: usize) -> Message {
        group_replication::presentation_limited(shown, total)
    }

    fn view(&self) -> MemberReportView<'_> {
        self.public_view()
    }
}

impl MemberReport for GaleraReport {
    type Metadata = MariadbGaleraMetadata;
    type Point = MariadbGaleraPoint;
    const DATASET: MysqlCaptureDataset = MysqlCaptureDataset::Galera;
    const SOURCE: &'static str = MARIADB_GALERA_SOURCE;
    const IN_A_SCAN: &'static str = CLUSTER_HEALTH.name;
    const LIST: fn(Vec<Self>) -> MysqlReport = MysqlReport::Galera;

    fn recorded<Row, Read, Focus>(fact: &MysqlFact<Row, Read, Focus>) -> Option<&RecordedRead<Read>> {
        if let MysqlFact::Galera(read) = fact { Some(read) } else { None }
    }

    fn hold<Row, Read, Focus>(read: RecordedRead<Read>) -> MysqlFact<Row, Read, Focus> {
        MysqlFact::Galera(read)
    }

    fn metadata<Row, Read, Focus>(scope: &MysqlFact<Row, Read, Focus>) -> Option<&Self::Metadata> {
        if let MysqlFact::GaleraScope { metadata } = scope { Some(metadata) } else { None }
    }

    fn point<Row, Read, Focus>(row: &MysqlFact<Row, Read, Focus>) -> Option<&Self::Point> {
        if let MysqlFact::MariadbGalera(point) = row { Some(point) } else { None }
    }

    fn explain(read: MemberRead<'_, Self::Metadata, Self::Point>) -> Result<Self> {
        galera::explain(read)
    }

    fn unavailable(reason: &Message) -> Self {
        galera::unavailable(reason)
    }

    fn invalid_original() -> Message {
        galera::invalid_original()
    }

    fn presentation_limited(shown: usize, total: usize) -> Message {
        galera::presentation_limited(shown, total)
    }

    fn view(&self) -> MemberReportView<'_> {
        self.public_view()
    }
}

/// A scan has no rows of its own here. Its captures keep their own servers and times, and nothing joins them with it.
pub(super) fn scanned<Report, Row, Read, Focus, Scan>(_: &ReportContext<'_>, scan: &Scan) -> Explained<MysqlReport>
where
    Report: MemberReport,
    Row: 'static,
    Read: SavedCapture + LendsRead<MysqlFact<Row, Read, Focus>> + 'static,
    Focus: 'static,
    Scan: ScanFacts<MysqlFact<Row, Read, Focus>>,
{
    let reports = capture_history::explain(
        scan.facts().filter_map(Report::recorded),
        recorded::<Report, Row, Read, Focus>,
        Report::unavailable,
        Report::invalid_original(),
        Report::presentation_limited,
    );
    reports.map(|reports| Ok(Report::LIST(reports))).into()
}

fn recorded<Report, Row, Read, Focus>(recorded: &RecordedRead<Read>) -> Result<Report>
where
    Report: MemberReport,
    Read: LendsRead<MysqlFact<Row, Read, Focus>>,
{
    match recorded {
        RecordedRead::Captured { read } => explained(&read.lend_read(DatasetFields::Native(Report::DATASET))?),
        RecordedRead::Unavailable { reason } => Ok(Report::unavailable(reason)),
    }
}

pub(super) fn saved<Report: MemberReport, Row, Read, Focus>(
    read: &OwnRead<'_, MysqlFact<Row, Read, Focus>>,
) -> Result<MysqlReport> {
    Ok(Report::LIST(vec![explained(read)?]))
}

/// The report's own explanation compares the rows with what the read recorded. What the read calls itself stands only in
/// the capture.
fn explained<Report: MemberReport, Row, Read, Focus>(
    read: &OwnRead<'_, MysqlFact<Row, Read, Focus>>,
) -> Result<Report> {
    if read.source != Report::SOURCE {
        return Err(locate_error!(invalid()));
    }
    let metadata = read.scope.and_then(Report::metadata).ok_or_else(|| locate_error!(invalid()))?;
    let rows = read.rows.iter().map(|row| {
        let point = Report::point(row.own()?).ok_or_else(|| locate_error!(invalid()))?;
        Ok(MemberRow { source: row.sample.source.as_str(), key: row.sample.key, point })
    });
    Report::explain(MemberRead {
        context: read.context.clone(),
        metadata,
        sources: read.declared,
        native_rows: read.records,
        observations: &rows.collect::<Result<Vec<_>>>()?,
        read_complete: read.is_complete(),
    })
}

pub(super) fn keep<Report, Row, Read, Focus, Scan>(scan: &mut Scan, read: Box<Read>) -> Result<()>
where
    Report: MemberReport,
    Read: SavedCapture,
    Scan: ScanFacts<MysqlFact<Row, Read, Focus>>,
{
    let kept: SavedReads<MysqlFact<Row, Read, Focus>, Read> = SavedReads {
        source: Report::IN_A_SCAN,
        scope: MeasurementScope::Server,
        lend: Report::recorded,
        hold: Report::hold,
    };
    kept.append(scan, read)
}

pub(super) fn text(report: &impl MemberReport) -> String {
    let report = report.view();
    let mut text = native_work_summary(
        Summary {
            title: report.title,
            summary: report.summary,
            source: SourceQualification::Multiple(report.sources),
            limitations: report.limitations,
        },
        report.entries.iter().map(|entry| {
            let mut details = vec![entry.explanation.to_string()];
            details.extend(
                entry
                    .groups
                    .iter()
                    .flat_map(|group| report.group_fields(group))
                    .chain(report.fields(entry, MemberReportSurface::Text))
                    .map(|field| {
                        t!(
                            "evidence.cli.replication_field",
                            label = &field.label,
                            value = field
                                .value
                                .as_deref()
                                .map(statement::preview)
                                .unwrap_or_else(|| t!("evidence.cli.replication_unknown"))
                        )
                    }),
            );
            details.push(entry.investigation.clone());
            details.push(entry.verify.clone());
            (entry.title.as_str(), details)
        }),
    );
    if let Some((from, until)) = report.original_read_bounds {
        text.push('\n');
        text.push_str(&t!("evidence.cli.replication_bounds", from = from, until = until));
    }
    append_remaining_limitations(&mut text, report.limitations);
    text
}

pub(super) fn shown(report: &impl MemberReport, policy: SqlDisclosure) -> Value {
    value(&report.view(), Some(policy))
}

pub(super) fn local<Row, Read, Focus>(
    report: &MysqlReport,
    rows: &dyn SavedRows<MysqlFact<Row, Read, Focus>>,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    let view = match report {
        MysqlReport::GroupReplication(reports) => only(reports)?.view(),
        MysqlReport::Galera(reports) => only(reports)?.view(),
        MysqlReport::SessionMemory(_) | MysqlReport::RuntimeDistributions(_) => {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
    };
    let mut value = value(&view, policy);
    if let Some(entries) = value["entries"].as_array_mut() {
        for (entry, original) in entries.iter_mut().zip(view.entries) {
            entry["reference"] = json!(rows.reference(&original.reference.observation_key));
        }
    }
    Ok(value)
}

/// The first entries, without a native identity and without the receipt. `None` is the operator of the machine.
fn value(report: &MemberReportView<'_>, policy: Option<SqlDisclosure>) -> Value {
    let field =
        |field: &ReplicationField| policy.map_or_else(|| field.clone(), |policy| mask_replication_field(field, policy));
    let sources: Vec<_> = report
        .sources
        .iter()
        .map(|source| policy.map_or_else(|| source.clone(), |policy| mask_source_outcome(source, policy)))
        .collect();
    let entries = report
        .entries
        .iter()
        .take(ENTRY_LIMIT)
        .map(|entry| {
            let groups = entry
                .groups
                .iter()
                .map(|group| {
                    json!({
                        "title": group.title,
                        "fields": report.group_fields(group).map(field).collect::<Vec<_>>(),
                    })
                })
                .collect::<Vec<_>>();
            json!({
                "title": entry.title,
                "explanation": entry.explanation,
                "fields": report.fields(entry, MemberReportSurface::Compact).map(field).collect::<Vec<_>>(),
                "groups": groups,
                "investigation": entry.investigation,
                "verify": entry.verify,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "title": report.title,
        "summary": report.summary,
        "sources": sources,
        "limitations": report.limitations,
        "read_complete": report.read_complete,
        "native_rows": report.native_rows,
        "observed_rows": report.observed_rows,
        "entries_available": report.entries.len(),
        "entries_presented": entries.len(),
        "entries_omitted": report.entries.len() - entries.len(),
        "entries_limited": report.entries_limited || report.entries.len() > entries.len(),
        "entries": entries,
        "original_read_bounds": report.original_read_bounds.map(|(from, until)| json!({"from": from, "until": until})),
    })
}

#[cfg(test)]
mod tests;

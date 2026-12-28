//! The report that only YugabyteDB has: what the nodes had left in one saved capture. A live scan shows the same rows beside
//! its waits, so it needs no report of its own.

use crate::{
    ID,
    evidence::{YB_SERVERS_METRICS_SOURCE, YugabyteFact, rows::FactIn},
    own_waits,
    saved_nodes::SavedNodes,
    scan_sources::NODE_RESOURCES,
};
use culprit_check_kit::{
    own_reports::{OwnReports, ReportDecl},
    sections::{DetailSection, SectionTitle},
};
use culprit_model::{
    Result, SectionHeader, SourceId, SourceOutcome, SourceState, catalog_key, disclosure::SqlDisclosure,
};
use culprit_protocol::{
    DatasetFields,
    captured_snapshot::CapturedSnapshotRead,
    own_rows::{HostRow, RequestIn},
    own_scan::TakesReads,
    saved_report::{
        Archive, Keep, LocalReport, OwnRead, ReadSources, ReportPlace, SavedExplain, SavedReportDecl, SavedReports,
        SavedRows, WithoutQueryGrant,
    },
    settings::SettingObservation,
};
use culprit_yugabyte_portable::reports::NodeResources;
use serde_json::{Value, json};

const TITLE: SectionTitle = SectionTitle::new(catalog_key!("provider.yugabyte.resources.source"));

culprit_check_kit::own_reports! {
    /// One finished report.
    #[derive(PartialEq, culprit_model::EngineOwners)]
    #[engine_owners(api = culprit_model, fixed = crate::ID)]
    pub enum YugabyteReport, kinds YugabyteReportKind {
        node_resources => NodeResources(Box<NodeResources>) {
            own_screen: "a table of the nodes, each with its memory and its CPU beside YB-TServer's own memory",
            header: header,
            text: text,
            shown: shown,
        },
    }
}

impl<Read: 'static, Scan: 'static> OwnReports<Scan> for YugabyteFact<Read> {
    type Report = YugabyteReport;
    const REPORTS: &'static [ReportDecl<Scan, YugabyteReport>] = &[];
}

impl<Row: HostRow<Source: 'static, Session: 'static, Lock: 'static> + 'static> SavedReports for FactIn<Row> {
    type Kind = YugabyteReportKind;
    type Report = YugabyteReport;
    type Read = CapturedSnapshotRead<Row::Source, Row>;
    type SettingRead = CapturedSnapshotRead<Row::Source, SettingObservation>;
    type Source = Row::Source;
    type Request = RequestIn<Row>;
    const SAVED: &'static [SavedReportDecl<Self>] = &[SavedReportDecl {
        kind: YugabyteReportKind::NodeResources,
        datasets: &[DatasetFields::Operational],
        place: ReportPlace::Database,
        sources: ReadSources::Only(&[YB_SERVERS_METRICS_SOURCE]),
        archive: Archive::Original("node-resources"),
        related: None,
        attach_option: None,
        local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Masked, json: local }),
        // A window shows the nodes of its whole time in a section of its own.
        window: None,
        explain: SavedExplain::Plain(saved),
    }];

    /// A scan reads the nodes itself.
    fn keep<Scan: TakesReads<Self>>(
        kind: YugabyteReportKind,
        _: DatasetFields<Self::Dataset>,
    ) -> Option<Keep<Scan, Self::Read>> {
        match kind {
            YugabyteReportKind::NodeResources => None,
        }
    }
}

fn saved<Read>(read: &OwnRead<'_, YugabyteFact<Read>>) -> Result<YugabyteReport> {
    Ok(YugabyteReport::NodeResources(Box::new(SavedNodes::alone(read)?.report())))
}

/// Why a node is missing, or all of them, is the last thing that the report says.
fn header(report: &NodeResources, section: DetailSection<'_>) -> Result<SectionHeader> {
    let state = match (report.partial, report.nodes.is_empty()) {
        (false, _) => SourceState::Collected,
        (true, false) => SourceState::Partial,
        (true, true) => SourceState::Unavailable,
    };
    let reason = report.notes.last().filter(|_| report.partial).cloned();
    let outcome = SourceOutcome { source: SourceId::parse(NODE_RESOURCES.name)?, state, reason };
    section.current(&ID)?.titled(TITLE.localized(), |sources| sources.outcome(&outcome))
}

fn text(report: &NodeResources) -> String {
    own_waits::node_resources(report).trim().into()
}

/// The names of nodes and what they measured. Nothing of it is a value of the customer's data.
fn shown(report: &NodeResources, _: SqlDisclosure) -> Value {
    json!(report.summary())
}

fn local<Read>(
    report: &YugabyteReport,
    _: &dyn SavedRows<YugabyteFact<Read>>,
    _: Option<SqlDisclosure>,
) -> Result<Value> {
    let YugabyteReport::NodeResources(report) = report;
    Ok(json!(report.summary()))
}

#[cfg(test)]
mod tests;

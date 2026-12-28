//! The reports that only MySQL and MariaDB have. Their host goes through these lists and names none of them.

#[cfg(test)]
mod captures;
mod members;
mod runtime_distributions;
mod session_memory;

use crate::{
    capture_dataset::MysqlCaptureDataset,
    facts::MysqlFact,
    operational_sections as slot,
    replication_reports::{galera::GaleraReport, group_replication::GroupReplicationReport},
    report_sections,
};
use culprit_check_kit::{
    own_reports::{OwnReports, ReportDecl},
    presentation::memory_participants::participants,
};
use culprit_model::{SharedResourceKind, reports::memory_participants::MemoryParticipantsReport};
use culprit_mysql_portable::reports::RuntimeDistributionReport;
use culprit_protocol::{
    DatasetFields, WindowMemoryGrantKind,
    capture_history::SavedCapture,
    captured_snapshot::CapturedSnapshotRead,
    own_scan::{ScanFacts, TakesReads},
    saved_report::{
        Archive, CaptureReadRequest, Keep, LendsRead, LocalReport, ReadSources, ReportPlace, SavedExplain,
        SavedReportDecl, SavedReports, WindowMemory, WindowPart, WithoutQueryGrant,
    },
    settings::SettingObservation,
};

culprit_check_kit::own_reports! {
    /// One finished report.
    #[derive(culprit_model::EngineOwners)]
    #[engine_owners(api = culprit_model, fixed = crate::ID)]
    pub enum MysqlReport, kinds MysqlReportKind {
        group_replication => GroupReplication(Vec<GroupReplicationReport>) {
            own_screen: "each saved read of the group is a list of its own, with the member that it was read from",
            header: report_sections::group_replication,
            text: members::text,
            shown: members::shown,
        },
        galera => Galera(Vec<GaleraReport>) {
            own_screen: "each saved read of the node is a list of its own, with the node that it was read from",
            header: report_sections::galera,
            text: members::text,
            shown: members::shown,
        },
        session_memory => SessionMemory(Box<MemoryParticipantsReport>) {
            own_screen: "each entry is joined to its recorded session",
            header: report_sections::session_memory,
            text: participants,
            shown: session_memory::shown,
        },
        runtime_distributions => RuntimeDistributions(Box<RuntimeDistributionReport>) {
            own_screen: "each entry is a population of its own, with the time of its read and its own reset",
            header: report_sections::runtime_distributions,
            text: runtime_distributions::text,
            shown: runtime_distributions::shown,
        },
    }
}

/// What a scan makes of its own facts and of the whole captures that it keeps.
impl<Row, Read, Focus, Scan> OwnReports<Scan> for MysqlFact<Row, Read, Focus>
where
    Row: 'static,
    Read: SavedCapture + LendsRead<Self> + 'static,
    Focus: 'static,
    Scan: ScanFacts<Self> + 'static,
{
    type Report = MysqlReport;
    const REPORTS: &'static [ReportDecl<Scan, MysqlReport>] = &[
        ReportDecl {
            slot: slot::GROUP_REPLICATION,
            explain: members::scanned::<GroupReplicationReport, Row, Read, Focus, Scan>,
        },
        ReportDecl { slot: slot::GALERA, explain: members::scanned::<GaleraReport, Row, Read, Focus, Scan> },
        ReportDecl { slot: slot::SESSION_MEMORY, explain: session_memory::scanned::<Row, Read, Focus, Scan> },
    ];
}

/// What one saved capture makes of its rows.
impl<Row, Read, Focus> SavedReports for MysqlFact<Row, Read, Focus>
where
    Row: 'static,
    Read: SavedCapture + CaptureReadRequest<Source: 'static, Request: 'static> + 'static,
    Focus: 'static,
{
    type Kind = MysqlReportKind;
    type Report = MysqlReport;
    type Read = Read;
    type SettingRead = CapturedSnapshotRead<Read::Source, SettingObservation>;
    type Source = Read::Source;
    type Request = Read::Request;
    const SAVED: &'static [SavedReportDecl<Self>] = &[
        SavedReportDecl {
            kind: MysqlReportKind::GroupReplication,
            datasets: &[DatasetFields::Native(MysqlCaptureDataset::GroupReplication)],
            place: ReportPlace::Shared(&[SharedResourceKind::Instance]),
            sources: ReadSources::All,
            archive: Archive::Masked("group-replication"),
            related: None,
            attach_option: None,
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Masked, json: members::local }),
            window: None,
            explain: SavedExplain::Plain(members::saved::<GroupReplicationReport, _, _, _>),
        },
        SavedReportDecl {
            kind: MysqlReportKind::Galera,
            datasets: &[DatasetFields::Native(MysqlCaptureDataset::Galera)],
            place: ReportPlace::Shared(&[SharedResourceKind::Instance]),
            sources: ReadSources::All,
            archive: Archive::Masked("galera"),
            related: None,
            attach_option: None,
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Masked, json: members::local }),
            window: None,
            explain: SavedExplain::Plain(members::saved::<GaleraReport, _, _, _>),
        },
        SavedReportDecl {
            kind: MysqlReportKind::SessionMemory,
            datasets: &[DatasetFields::Native(MysqlCaptureDataset::SessionMemory)],
            place: ReportPlace::Shared(&[SharedResourceKind::Instance]),
            sources: ReadSources::One,
            archive: Archive::Original("session-memory"),
            related: None,
            attach_option: None,
            local: None,
            window: Some(WindowPart::Memory(WindowMemory {
                kind: WindowMemoryGrantKind::SessionMemory,
                participants: session_memory::in_window,
            })),
            explain: SavedExplain::Plain(session_memory::saved),
        },
        SavedReportDecl {
            kind: MysqlReportKind::RuntimeDistributions,
            datasets: &[DatasetFields::Native(MysqlCaptureDataset::RuntimeDistributions)],
            place: ReportPlace::Database,
            sources: ReadSources::All,
            archive: Archive::Original("runtime-distributions"),
            related: None,
            attach_option: None,
            local: None,
            window: None,
            explain: SavedExplain::Plain(runtime_distributions::saved),
        },
    ];

    fn keep<Scan: TakesReads<Self>>(
        kind: MysqlReportKind,
        _: DatasetFields<Self::Dataset>,
    ) -> Option<Keep<Scan, Read>> {
        match kind {
            MysqlReportKind::GroupReplication => Some(members::keep::<GroupReplicationReport, Row, Read, Focus, Scan>),
            MysqlReportKind::Galera => Some(members::keep::<GaleraReport, Row, Read, Focus, Scan>),
            MysqlReportKind::SessionMemory | MysqlReportKind::RuntimeDistributions => None,
        }
    }
}

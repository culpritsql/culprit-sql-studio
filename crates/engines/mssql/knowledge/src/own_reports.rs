//! The reports that only SQL Server has. Their host goes through these lists and names none of them.

mod task_space;

use crate::{facts::MssqlFact, operational_sections as slot, report_sections};
use culprit_check_kit::own_reports::{OwnReports, ReportDecl};
use culprit_mssql_portable::{capture::MssqlDataset, reports::task_space::TaskSpaceReport};
use culprit_protocol::{
    DatasetFields,
    activity::{ActivityLock, RequestPoint, RequestSession},
    captured_snapshot::CapturedSnapshotRead,
    own_scan::ScanFacts,
    saved_report::{
        Archive, Keep, LocalReport, ReadSources, ReportPlace, SavedReportDecl, SavedReports, WithoutQueryGrant,
    },
};

culprit_check_kit::own_reports! {
    /// One finished report.
    #[derive(culprit_model::EngineOwners)]
    #[engine_owners(api = culprit_model, fixed = crate::ID)]
    pub enum MssqlReport, kinds MssqlReportKind {
        task_space => TaskSpace(Box<TaskSpaceReport>) {
            own_screen: "each entry is joined to its recorded task and shows the statement",
            header: report_sections::task_space,
            text: task_space::text,
            shown: task_space::shown,
        },
    }
}

/// What a scan makes of its own facts.
impl<Session, Lock, Source, Row> OwnReports for MssqlFact<RequestPoint<Session, Lock>, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: 'static,
    Row: 'static,
{
    type Report = MssqlReport;
    const REPORTS: &'static [ReportDecl<Self, MssqlReport>] =
        &[ReportDecl { slot: slot::TASK_SPACE, explain: task_space::scanned }];
}

/// What one saved capture makes of its rows.
impl<Session, Lock, Source, Row> SavedReports for MssqlFact<RequestPoint<Session, Lock>, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: 'static,
    Row: 'static,
{
    type Kind = MssqlReportKind;
    type Report = MssqlReport;
    type Read = CapturedSnapshotRead<Source, Row>;
    const SAVED: &'static [SavedReportDecl<Self>] = &[SavedReportDecl {
        kind: MssqlReportKind::TaskSpace,
        datasets: &[DatasetFields::Native(MssqlDataset::TaskSpace)],
        place: ReportPlace::Database,
        sources: ReadSources::One,
        archive: Archive::Masked("task-space"),
        local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Refused, json: task_space::local }),
        explain: task_space::saved,
    }];

    fn keep<Scan: ScanFacts<Self>>(kind: MssqlReportKind) -> Option<Keep<Scan, Self::Read>> {
        match kind {
            MssqlReportKind::TaskSpace => None,
        }
    }
}

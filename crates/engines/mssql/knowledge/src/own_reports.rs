//! The reports that only SQL Server has. Their host goes through these lists and names none of them.

mod task_space;

use crate::{facts::MssqlFact, operational_sections as slot, report_sections};
use culprit_check_kit::own_reports::{OwnReports, ReportDecl};
use culprit_mssql_portable::{capture::MssqlDataset, reports::task_space::TaskSpaceReport};
use culprit_protocol::{
    DatasetFields,
    activity::{ActivityLock, RequestPoint, RequestSession},
    saved_report::{SavedReportDecl, SavedReports, WithoutQueryGrant},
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
    type Dataset = MssqlDataset;
    type Report = MssqlReport;
    const SAVED: &'static [SavedReportDecl<Self, MssqlReportKind, MssqlDataset, MssqlReport>] = &[SavedReportDecl {
        kind: MssqlReportKind::TaskSpace,
        dataset: DatasetFields::Native(MssqlDataset::TaskSpace),
        archive: Some("task-space"),
        without_query_grant: WithoutQueryGrant::Refused,
        explain: task_space::saved,
        local: task_space::local,
    }];
}

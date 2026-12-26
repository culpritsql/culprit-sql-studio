//! The reports that only SQL Server has. Their host goes through these lists and names none of them.

pub mod change_capture;
pub mod compiler_admission;
pub mod completed_spills;
pub mod counter_ratios;
pub mod database_properties;
pub mod full_text_populations;
pub mod index_configuration;
pub mod indexed_views;
pub mod instance_resources;
pub mod managed_instance;
pub mod memory_failures;
pub mod page_server_reads;
pub mod page_waits;
pub mod performance_counters;
pub mod query_compilation;
pub mod request_memory;
pub mod storage;
pub mod table_catalog;
pub mod table_memory;
mod task_space;

use crate::{
    facts::{
        MssqlFact,
        scan::{OwnScan, ReadIn, SavedIn},
    },
    operational_sections as slot, report_sections,
};
use culprit_check_kit::own_reports::{OwnReports, Refused, ReportDecl};
use culprit_model::{
    Result,
    i18n::{Message, MessageValue},
};
use culprit_mssql_portable::{capture::MssqlDataset, reports::task_space::TaskSpaceReport};
use culprit_protocol::{
    DatasetFields,
    activity::{ActivityLock, RequestPoint, RequestSession},
    capture_history::{self, RecordedRead},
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

/// The report of one read. If the read doesn't hold up, the scan says so under the read's source.
fn explained<R>(source: &str, reason: Message, report: Result<R>) -> Option<std::result::Result<R, Refused>> {
    Some(report.map_err(|_| Refused { source: source.to_owned(), reason }))
}

/// Each saved read of one kind as a report of its own. One that doesn't hold up says so itself, so none is refused.
fn replayed<'a, Scan: OwnScan + 'a, R>(
    originals: impl IntoIterator<Item = &'a SavedIn<Scan>>,
    explain: fn(&ReadIn<Scan>) -> Result<R>,
    unavailable: fn(&Message) -> R,
    invalid: Message,
    limited: fn(usize, usize) -> Message,
) -> Vec<std::result::Result<R, Refused>>
where
    ReadIn<Scan>: 'a,
{
    let explain = |original: &SavedIn<Scan>| match original {
        RecordedRead::Captured { read } => explain(read),
        RecordedRead::Unavailable { reason } => Ok(unavailable(reason)),
    };
    let reports = capture_history::explain(originals, explain, unavailable, invalid, limited);
    reports.into_iter().flatten().map(Ok).collect()
}

fn count(rows: usize) -> MessageValue {
    MessageValue::Digits(rows.to_string())
}

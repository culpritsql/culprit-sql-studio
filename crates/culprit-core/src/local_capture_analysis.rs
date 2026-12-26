//! Offline analysis choices describe the original captures they accept. Native reports belong to their engine.

use culprit_mssql::resources::space::report::StorageReport;

use crate::*;
use culprit_protocol::reports::{
    connection_outcome_report::ConnectionOutcomeReport, current_request_work_report::CurrentRequestWorkReport,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

// One declaration binds the dataset and the typed report. Each of these reports has a reader of its own; only the
// sections of labels and values are made here.
macro_rules! native_analyses {
    ($kind:ident, $report:ident,
     $(sections $section:ident($of:ty) => $section_datasets:path, $explain:path;)?
     specialized { $($other:ident => $plan:expr),* $(,)? },
     snapshots { $($name:ident($body:ty) => $datasets:expr),* $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, ts_rs::TS)]
        #[serde(rename_all = "snake_case")]
        #[ts(export)]
        pub enum $kind {
            $($other,)*
            $($name,)*
            // Whoever names an analysis doesn't see which of them are sections.
            $(#[serde(untagged)] $section($of),)?
        }
        impl $kind {
            pub(super) fn all() -> impl Iterator<Item = Self> {
                [$(Self::$other,)* $(Self::$name,)*].into_iter()
                    $(.chain(<$of>::ALL.iter().copied().map(Self::$section)))?
            }
            pub(super) fn read_plan(self) -> crate::LocalCaptureReadPlan {
                match self {
                    $(Self::$other => $plan,)*
                    $(Self::$name => crate::LocalCaptureReadPlan::Snapshot($datasets),)*
                    $(Self::$section(section) => crate::LocalCaptureReadPlan::Snapshot($section_datasets(section)),)?
                }
            }

            pub(crate) fn report_from_snapshot(
                self,
                read: &crate::telemetry::CapturedOperationalRead,
            ) -> culprit_model::Result<$report> {
                match self {
                    $(Self::$other => Err(culprit_model::error_detail::DeliveryProblem::UnsupportedSchema.error()),)*
                    $(Self::$name => Err(culprit_model::error_detail::DeliveryProblem::UnsupportedSchema.error()),)*
                    $(Self::$section(section) =>
                        $explain(section, read).map(|report| $report::$section { section, report: Box::new(report) }),)?
                }
            }
        }
        #[derive(Debug)]
        pub enum $report {
            $( $name(Box<$body>), )*
            $( $section { section: $of, report: Box<culprit_model::GenericSection> }, )?
        }
        impl $report {
            pub(super) fn kind(&self) -> $kind {
                match self {
                    $( Self::$name(_) => $kind::$name, )*
                    $( Self::$section { section, .. } => $kind::$section(*section), )?
                }
            }
        }
    };
}

pub(crate) mod mssql;
pub use mssql::{MssqlCaptureAnalysis, MssqlSnapshotReport};
/// A closed analysis choice; selecting an analysis starts no native collection or source discovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum LocalCaptureAnalysisKind {
    IncidentHistory,
    SourceOverhead,
    QueryWaitFragments,
    RuntimeFragments,
    ConnectionOutcomes,
    Jobs,
    Replication,
    CurrentRequestWork,
    StatementWork,
    MaintenanceProgress,
    Storage,
    CatalogObjects,
    CatalogMeasurements,
    Blocking,
    SessionCensus,
    WaitCounters,
    #[serde(untagged)]
    Mssql(MssqlCaptureAnalysis),
    /// A report that only its own engine has.
    #[serde(untagged)]
    Engine(EngineReportKind),
}

impl LocalCaptureAnalysisKind {
    pub fn all() -> impl Iterator<Item = Self> {
        [
            Self::IncidentHistory,
            Self::SourceOverhead,
            Self::QueryWaitFragments,
            Self::RuntimeFragments,
            Self::ConnectionOutcomes,
            Self::Jobs,
            Self::Replication,
            Self::CurrentRequestWork,
            Self::StatementWork,
            Self::MaintenanceProgress,
            Self::Storage,
            Self::CatalogObjects,
            Self::CatalogMeasurements,
            Self::Blocking,
            Self::SessionCensus,
            Self::WaitCounters,
        ]
        .into_iter()
        .chain(MssqlCaptureAnalysis::all().map(Self::Mssql))
        .chain(EngineReportKind::of_local_captures().map(Self::Engine))
    }
    pub fn read_plan(self) -> LocalCaptureReadPlan {
        use crate::telemetry::SnapshotDataset as Dataset;
        use LocalCaptureReadPlan as Plan;
        match self {
            Self::IncidentHistory => Plan::IncidentHistory,
            Self::SourceOverhead => Plan::SourceOverhead,
            Self::QueryWaitFragments => Plan::QueryWaits,
            Self::RuntimeFragments => Plan::QueryRuntime,
            Self::ConnectionOutcomes => Plan::Snapshot(&[Dataset::Operational]),
            Self::Jobs => Plan::Snapshot(&[Dataset::Jobs]),
            Self::Replication => Plan::Replication,
            Self::CurrentRequestWork => Plan::Snapshot(&[Dataset::CurrentRequestWork]),
            Self::StatementWork => Plan::Snapshot(&[Dataset::StatementCounters]),
            Self::MaintenanceProgress => Plan::Snapshot(&[Dataset::MaintenanceProgress]),
            Self::Storage => Plan::Snapshot(&[Dataset::Operational]),
            Self::CatalogObjects => Plan::Snapshot(&[Dataset::Objects, Dataset::Triggers]),
            Self::CatalogMeasurements => Plan::Snapshot(&[Dataset::Statistics, Dataset::Sequences]),
            Self::Blocking => Plan::Blocking,
            Self::SessionCensus => Plan::Activity,
            Self::WaitCounters => Plan::Snapshot(crate::engines::wait_counters::datasets()),
            Self::Mssql(kind) => kind.read_plan(),
            Self::Engine(kind) if kind.history().is_some() => Plan::ResourceSamples,
            Self::Engine(kind) => Plan::Snapshot(kind.datasets()),
        }
    }
    pub fn accepts_snapshot_dataset(self, dataset: crate::telemetry::SnapshotDataset) -> bool {
        matches!(self.read_plan(), LocalCaptureReadPlan::Snapshot(datasets) if datasets.contains(&dataset))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalCaptureReadPlan {
    IncidentHistory,
    SourceOverhead,
    ResourceSamples,
    Replication,
    Activity,
    QueryRuntime,
    QueryWaits,
    Snapshot(&'static [crate::telemetry::SnapshotDataset]),
    Blocking,
}

/// Typed existing pure reports; none of these values creates a new native source or diagnostic authority.
#[derive(Debug)]
pub enum LocalSnapshotReport {
    ConnectionOutcomes(Box<ConnectionOutcomeReport>),
    Jobs { report: Box<JobsReport>, section: Box<culprit_model::JobsSection<culprit_model::JobEntryRow>> },
    CurrentRequestWork(Box<CurrentRequestWorkReport>),
    StatementWork(Box<StatementWorkReport>),
    MaintenanceProgress(Box<MaintenanceProgressReport>),
    Storage(Box<StorageReport>),
    Mssql(MssqlSnapshotReport),
    Engine(EngineReport),
}
impl LocalSnapshotReport {
    pub fn kind(&self) -> LocalCaptureAnalysisKind {
        match self {
            Self::ConnectionOutcomes(_) => LocalCaptureAnalysisKind::ConnectionOutcomes,
            Self::Jobs { .. } => LocalCaptureAnalysisKind::Jobs,
            Self::CurrentRequestWork(_) => LocalCaptureAnalysisKind::CurrentRequestWork,
            Self::StatementWork(_) => LocalCaptureAnalysisKind::StatementWork,
            Self::MaintenanceProgress(_) => LocalCaptureAnalysisKind::MaintenanceProgress,
            Self::Storage(_) => LocalCaptureAnalysisKind::Storage,
            Self::Mssql(report) => LocalCaptureAnalysisKind::Mssql(report.kind()),
            Self::Engine(report) => LocalCaptureAnalysisKind::Engine(report.kind()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LocalCaptureAnalysisKind;
    #[test]
    fn advertised_replay_names_are_unique_and_round_trip() {
        let mut names = std::collections::BTreeSet::new();
        for analysis in LocalCaptureAnalysisKind::all() {
            let json = serde_json::to_value(analysis).unwrap();
            assert!(names.insert(json.as_str().unwrap().to_owned()), "{json}");
            assert_eq!(serde_json::from_value::<LocalCaptureAnalysisKind>(json).unwrap(), analysis);
        }
    }
}

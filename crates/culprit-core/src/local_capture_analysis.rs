//! Offline analysis choices describe the original captures they accept. Native reports belong to their engine.

use culprit_mssql::resources::space::report::StorageReport;

use crate::*;
use culprit_protocol::reports::{
    connection_outcome_report::ConnectionOutcomeReport, current_request_work_report::CurrentRequestWorkReport,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

// One declaration binds the dataset, native population, typed report and interpreter.
// Only interpreters that need a resolved engine receive the admitted owner.
macro_rules! native_analyses {
    ($kind:ident, $report:ident $(with $owner:ident)?,
     $(sections $section:ident($of:ty) => $section_datasets:path, $explain:path;)?
     specialized { $($other:ident => $plan:expr),* $(,)? },
     snapshots { $($name:ident($body:ty) => $datasets:expr
        $(; $reader:ident($selection:ident, $interpret:expr $(, local = $local:path)? $(, owner = $access:ident)? $(, admitted = $reader_in:ident)?))?),* $(,)? }) => {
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
                $($owner: culprit_model::engine_access::EngineAccess,)?
            ) -> culprit_model::Result<$report> {
                match self {
                    $(Self::$other => Err(culprit_model::error_detail::DeliveryProblem::UnsupportedSchema.error()),)*
                    $(Self::$name => native_analyses!(@local read, $report, $name $(, $selection, $interpret $(, local = $local)? $(, owner = $access)?)?),)*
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

        $($(
            pub fn $reader(capture: &crate::evidence::EvidenceCapture $(, $access: &culprit_model::Roster)?)
                -> culprit_model::Result<crate::collected_resource_analysis::CollectedResourceAnalysis<Box<$body>>>
            {
                capture.snapshot_report::<crate::Observation, _>(
                    $datasets,
                    culprit_evidence::original_projection::state::reports::SnapshotSources::$selection,
                    native_analyses!(@archive capture, $interpret $(, $access)?),
                )
            }

            $(
                pub fn $reader_in(
                    capture: &crate::evidence::EvidenceCapture,
                    roster: &culprit_model::Roster,
                ) -> culprit_model::Result<crate::collected_resource_analysis::CollectedResourceAnalysis<Box<$body>>> {
                    capture.snapshot_report::<crate::Observation, _>(
                        $datasets,
                        culprit_evidence::original_projection::state::reports::SnapshotSources::$selection,
                        |rows: crate::evidence::OperationalRows<'_>| {
                            roster.require(&rows.source.target.engine())?;
                            culprit_evidence::original_projection::admit_captures_in(std::iter::once(capture), roster)?;
                            ($interpret)(rows).map(Box::new)
                        },
                    )
                }
            )?
        )?)*
    };
    (@local $read:ident, $report:ident, $name:ident, $selection:ident, $interpret:expr) => {
        culprit_evidence::original_projection::state::reports::SnapshotSources::$selection
            .interpret_local($read, $interpret).map(Box::new).map($report::$name)
    };
    (@archive $_capture:ident, $interpret:expr) => {
        |rows: crate::evidence::OperationalRows<'_>| ($interpret)(rows).map(Box::new)
    };
    (@archive $capture:ident, $interpret:expr, $roster:ident) => {
        |rows: crate::evidence::OperationalRows<'_>| {
            let engine = $roster.require(&rows.source.target.engine())?;
            culprit_evidence::original_projection::admit_captures_in(std::iter::once($capture), $roster)?;
            $interpret(rows, culprit_model::engine_access::EngineAccess::admitted(engine)).map(Box::new)
        }
    };
    (@local $read:ident, $report:ident, $name:ident, $selection:ident, $interpret:expr, owner = $access:ident) => {
        culprit_evidence::original_projection::state::reports::SnapshotSources::$selection
            .interpret_local($read, |rows| $interpret(rows, $access)).map(Box::new).map($report::$name)
    };
    // Index reports word incomplete local receipts using their own catalog keys.
    (@local $read:ident, $report:ident, $name:ident, $selection:ident, $interpret:expr, local = $local:path) => {
        $local($read).map(Box::new).map($report::$name)
    };
    (@local $read:ident, $report:ident, $name:ident) => {
        Err(culprit_model::error_detail::DeliveryProblem::UnsupportedSchema.error())
    };
}

pub(crate) mod mssql;
pub use mssql::{MssqlCaptureAnalysis, MssqlSnapshotReport};
pub(crate) mod mysql;
pub use mysql::{MysqlCaptureAnalysis, MysqlSnapshotReport};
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
    #[serde(untagged)]
    Mssql(MssqlCaptureAnalysis),
    #[serde(untagged)]
    Mysql(MysqlCaptureAnalysis),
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
        ]
        .into_iter()
        .chain(MssqlCaptureAnalysis::all().map(Self::Mssql))
        .chain(MysqlCaptureAnalysis::all().map(Self::Mysql))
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
            Self::Mssql(kind) => kind.read_plan(),
            Self::Mysql(kind) => kind.read_plan(),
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
    Mysql(MysqlSnapshotReport),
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
            Self::Mysql(report) => LocalCaptureAnalysisKind::Mysql(report.kind()),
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

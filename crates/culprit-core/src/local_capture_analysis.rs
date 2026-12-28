//! Offline analysis choices describe the original captures they accept. Native reports belong to their engine.

use crate::*;
use culprit_protocol::reports::{
    connection_outcome_report::ConnectionOutcomeReport, current_request_work_report::CurrentRequestWorkReport,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A closed analysis choice; selecting an analysis starts no native collection or source discovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum LocalCaptureAnalysisKind {
    IncidentHistory,
    SourceOverhead,
    ConnectionOutcomes,
    Jobs,
    Replication,
    CurrentRequestWork,
    StatementWork,
    MaintenanceProgress,
    CatalogObjects,
    CatalogMeasurements,
    Blocking,
    SessionCensus,
    WaitCounters,
    /// A report that only its own engine has.
    #[serde(untagged)]
    Engine(EngineReportKind),
}

impl LocalCaptureAnalysisKind {
    pub fn all() -> impl Iterator<Item = Self> {
        [
            Self::IncidentHistory,
            Self::SourceOverhead,
            Self::ConnectionOutcomes,
            Self::Jobs,
            Self::Replication,
            Self::CurrentRequestWork,
            Self::StatementWork,
            Self::MaintenanceProgress,
            Self::CatalogObjects,
            Self::CatalogMeasurements,
            Self::Blocking,
            Self::SessionCensus,
            Self::WaitCounters,
        ]
        .into_iter()
        .chain(EngineReportKind::of_local_captures().map(Self::Engine))
    }
    pub fn read_plan(self) -> LocalCaptureReadPlan {
        use crate::telemetry::SnapshotDataset as Dataset;
        use LocalCaptureReadPlan as Plan;
        use culprit_protocol::TelemetryStream;
        match self {
            Self::IncidentHistory => Plan::IncidentHistory,
            Self::SourceOverhead => Plan::SourceOverhead,
            Self::ConnectionOutcomes => Plan::Snapshot(&[Dataset::Operational]),
            Self::Jobs => Plan::Snapshot(&[Dataset::Jobs]),
            Self::Replication => Plan::Replication,
            Self::CurrentRequestWork => Plan::Snapshot(&[Dataset::CurrentRequestWork]),
            Self::StatementWork => Plan::Snapshot(&[Dataset::StatementCounters]),
            Self::MaintenanceProgress => Plan::Snapshot(&[Dataset::MaintenanceProgress]),
            Self::CatalogObjects => Plan::Snapshot(&[Dataset::Objects, Dataset::Triggers]),
            Self::CatalogMeasurements => Plan::Snapshot(&[Dataset::Statistics, Dataset::Sequences]),
            Self::Blocking => Plan::Blocking,
            Self::SessionCensus => Plan::Activity,
            Self::WaitCounters => Plan::Snapshot(crate::engines::wait_counters::datasets()),
            Self::Engine(kind) if kind.history().is_some() => Plan::ResourceSamples,
            Self::Engine(kind) => match kind.query_history().map(|qh| qh.stream) {
                Some(TelemetryStream::QueryWaits) => Plan::QueryWaits,
                Some(TelemetryStream::QueryRuntime) | Some(_) => Plan::QueryRuntime,
                None => Plan::Snapshot(kind.datasets()),
            },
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

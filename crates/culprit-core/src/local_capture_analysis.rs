//! Closed local-capture analysis choices and typed snapshot report wrappers shared across synthesis and workspace readers.
use crate::telemetry::{MssqlDataset, MysqlDataset};
use crate::*;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A closed analysis choice; selecting an analysis starts no native collection or source discovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum LocalCaptureAnalysisKind {
    IncidentHistory,
    SourceOverhead,
    PageServerReads,
    QueryWaitFragments,
    RuntimeFragments,
    MemoryClerks,
    TempdbMetadataMemory,
    HyperscaleLogComponents,
    PerformanceCounters,
    DatabaseProperties,
    SuspectPages,
    TableFullText,
    TableTemporal,
    IndexConfiguration,
    IndexedViews,
    InstanceResources,
    ManagedInstanceResources,
    Compilation,
    ConfiguredLogRates,
    ConnectionOutcomes,
    Jobs,
    Cdc,
    ChangeFeed,
    ColumnstoreRowgroups,
    FullTextPopulations,
    TableMemory,
    GroupReplication,
    Replication,
    PoolSettings,
    WaitCounters,
    Galera,
    BackupHistory,
    RequestMemory,
    TaskSpace,
    CurrentRequestWork,
    StatementWork,
    MaintenanceProgress,
    CompletedSpills,
    Storage,
    Blocking,
    SessionCensus,
}

impl LocalCaptureAnalysisKind {
    pub const ALL: &'static [Self] = &[
        Self::IncidentHistory,
        Self::SourceOverhead,
        Self::PageServerReads,
        Self::QueryWaitFragments,
        Self::RuntimeFragments,
        Self::MemoryClerks,
        Self::TempdbMetadataMemory,
        Self::HyperscaleLogComponents,
        Self::PerformanceCounters,
        Self::DatabaseProperties,
        Self::SuspectPages,
        Self::TableFullText,
        Self::TableTemporal,
        Self::IndexConfiguration,
        Self::IndexedViews,
        Self::InstanceResources,
        Self::ManagedInstanceResources,
        Self::Compilation,
        Self::ConfiguredLogRates,
        Self::ConnectionOutcomes,
        Self::Jobs,
        Self::Cdc,
        Self::ChangeFeed,
        Self::ColumnstoreRowgroups,
        Self::FullTextPopulations,
        Self::TableMemory,
        Self::GroupReplication,
        Self::Replication,
        Self::PoolSettings,
        Self::WaitCounters,
        Self::Galera,
        Self::BackupHistory,
        Self::RequestMemory,
        Self::TaskSpace,
        Self::CurrentRequestWork,
        Self::StatementWork,
        Self::MaintenanceProgress,
        Self::CompletedSpills,
        Self::Storage,
        Self::Blocking,
        Self::SessionCensus,
    ];

    pub fn read_plan(self) -> LocalCaptureReadPlan {
        use crate::telemetry::SnapshotDataset as Dataset;
        use LocalCaptureReadPlan::{Activity, Blocking, Snapshot};
        match self {
            Self::IncidentHistory => LocalCaptureReadPlan::IncidentHistory,
            Self::SourceOverhead => LocalCaptureReadPlan::SourceOverhead,
            Self::PageServerReads | Self::RuntimeFragments => LocalCaptureReadPlan::QueryRuntime,
            Self::QueryWaitFragments => LocalCaptureReadPlan::QueryWaits,
            Self::Replication => LocalCaptureReadPlan::Replication,
            Self::PoolSettings => LocalCaptureReadPlan::PoolSettings,
            Self::WaitCounters => LocalCaptureReadPlan::WaitCounters,
            Self::ManagedInstanceResources => LocalCaptureReadPlan::ManagedInstanceResources,
            Self::Blocking => Blocking,
            Self::SessionCensus => Activity,
            Self::MemoryClerks
            | Self::TempdbMetadataMemory
            | Self::DatabaseProperties
            | Self::ConfiguredLogRates
            | Self::ConnectionOutcomes
            | Self::Storage => Snapshot(&[Dataset::Operational]),
            Self::InstanceResources => Snapshot(&[
                Dataset::Operational,
                Dataset::Mssql(MssqlDataset::NumaNodes),
                Dataset::Mssql(MssqlDataset::ProcessCpu),
            ]),
            Self::PerformanceCounters => {
                Snapshot(&[Dataset::Operational, Dataset::Mssql(MssqlDataset::DatabasePerformanceCounters)])
            }
            Self::HyperscaleLogComponents => Snapshot(&[Dataset::Mssql(MssqlDataset::HyperscaleLogComponents)]),
            Self::SuspectPages => Snapshot(&[Dataset::Mssql(MssqlDataset::SuspectPages)]),
            Self::IndexConfiguration => Snapshot(&[Dataset::Indexes, Dataset::Tables]),
            Self::IndexedViews => Snapshot(&[Dataset::Indexes]),
            Self::TableFullText | Self::TableTemporal => Snapshot(&[Dataset::Tables]),
            Self::Compilation => Snapshot(&[Dataset::Mssql(MssqlDataset::QueryCompilation)]),
            Self::Jobs => Snapshot(&[Dataset::Jobs]),
            Self::Cdc => Snapshot(&[Dataset::Mssql(MssqlDataset::Cdc)]),
            Self::ChangeFeed => Snapshot(&[Dataset::Mssql(MssqlDataset::ChangeFeed)]),
            Self::ColumnstoreRowgroups => Snapshot(&[Dataset::Mssql(MssqlDataset::ColumnstoreRowgroups)]),
            Self::FullTextPopulations => Snapshot(&[Dataset::Mssql(MssqlDataset::FullTextPopulations)]),
            Self::TableMemory => Snapshot(&[Dataset::Mssql(MssqlDataset::TableMemory)]),
            Self::GroupReplication => Snapshot(&[Dataset::Mysql(MysqlDataset::GroupReplication)]),
            Self::Galera => Snapshot(&[Dataset::Mysql(MysqlDataset::Galera)]),
            Self::BackupHistory => Snapshot(&[Dataset::Mssql(MssqlDataset::BackupHistory)]),
            Self::RequestMemory => Snapshot(&[Dataset::Mssql(MssqlDataset::CurrentRequestMemory)]),
            Self::TaskSpace => Snapshot(&[Dataset::Mssql(MssqlDataset::TaskSpace)]),
            Self::CurrentRequestWork => Snapshot(&[Dataset::CurrentRequestWork]),
            Self::StatementWork => Snapshot(&[Dataset::StatementCounters]),
            Self::MaintenanceProgress => Snapshot(&[Dataset::MaintenanceProgress]),
            Self::CompletedSpills => Snapshot(&[Dataset::Mssql(MssqlDataset::CachedRuntime)]),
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
    ManagedInstanceResources,
    Replication,
    PoolSettings,
    WaitCounters,
    Activity,
    QueryRuntime,
    QueryWaits,
    Snapshot(&'static [crate::telemetry::SnapshotDataset]),
    Blocking,
}

/// Typed existing pure reports; none of these values creates a new native source or diagnostic authority.
#[derive(Debug)]
pub enum LocalSnapshotReport {
    PerformanceCounters(Box<PerformanceCounterReport>),
    TempdbMetadataMemory(Box<TempdbMetadataMemoryReport>),
    DatabaseProperties(Box<DatabasePropertiesReport>),
    SuspectPages(Box<SuspectPageHistoryReport>),
    TableFullText(Box<TableFullTextReport>),
    TableTemporal(Box<TableTemporalReport>),
    IndexConfiguration(Box<IndexConfigurationReport>),
    IndexedViews(Box<IndexedViewsReport>),
    InstanceResources(Box<InstanceResourceReport>),
    Compilation(Box<CompilationReport>),
    ConfiguredLogRates(Box<ConfiguredLogRateReport>),
    ConnectionOutcomes(Box<ConnectionOutcomeReport>),
    Jobs(Box<JobsReport>),
    Cdc(Box<CdcReport>),
    ChangeFeed(Box<ChangeFeedReport>),
    ColumnstoreRowgroups(Box<ColumnstoreRowgroupReport>),
    FullTextPopulations(Box<FullTextPopulationReport>),
    TableMemory(Box<TableMemoryReport>),
    GroupReplication(Box<GroupReplicationReport>),
    Galera(Box<GaleraReport>),
    BackupHistory(Box<BackupHistoryReport>),
    RequestMemory(Box<MemoryParticipantsReport>),
    TaskSpace(Box<TaskSpaceReport>),
    CurrentRequestWork(Box<CurrentRequestWorkReport>),
    StatementWork(Box<StatementWorkReport>),
    MaintenanceProgress(Box<MaintenanceProgressReport>),
    CompletedSpills(Box<CompletedSpillReport>),
    Storage(Box<StorageReport>),
}

impl LocalSnapshotReport {
    pub fn kind(&self) -> LocalCaptureAnalysisKind {
        match self {
            Self::PerformanceCounters(_) => LocalCaptureAnalysisKind::PerformanceCounters,
            Self::TempdbMetadataMemory(_) => LocalCaptureAnalysisKind::TempdbMetadataMemory,
            Self::InstanceResources(_) => LocalCaptureAnalysisKind::InstanceResources,
            Self::DatabaseProperties(_) => LocalCaptureAnalysisKind::DatabaseProperties,
            Self::SuspectPages(_) => LocalCaptureAnalysisKind::SuspectPages,
            Self::TableFullText(_) => LocalCaptureAnalysisKind::TableFullText,
            Self::IndexConfiguration(_) => LocalCaptureAnalysisKind::IndexConfiguration,
            Self::IndexedViews(_) => LocalCaptureAnalysisKind::IndexedViews,
            Self::TableTemporal(_) => LocalCaptureAnalysisKind::TableTemporal,
            Self::Compilation(_) => LocalCaptureAnalysisKind::Compilation,
            Self::ConfiguredLogRates(_) => LocalCaptureAnalysisKind::ConfiguredLogRates,
            Self::ConnectionOutcomes(_) => LocalCaptureAnalysisKind::ConnectionOutcomes,
            Self::Jobs(_) => LocalCaptureAnalysisKind::Jobs,
            Self::Cdc(_) => LocalCaptureAnalysisKind::Cdc,
            Self::ChangeFeed(_) => LocalCaptureAnalysisKind::ChangeFeed,
            Self::ColumnstoreRowgroups(_) => LocalCaptureAnalysisKind::ColumnstoreRowgroups,
            Self::FullTextPopulations(_) => LocalCaptureAnalysisKind::FullTextPopulations,
            Self::TableMemory(_) => LocalCaptureAnalysisKind::TableMemory,
            Self::GroupReplication(_) => LocalCaptureAnalysisKind::GroupReplication,
            Self::Galera(_) => LocalCaptureAnalysisKind::Galera,
            Self::BackupHistory(_) => LocalCaptureAnalysisKind::BackupHistory,
            Self::RequestMemory(_) => LocalCaptureAnalysisKind::RequestMemory,
            Self::TaskSpace(_) => LocalCaptureAnalysisKind::TaskSpace,
            Self::CurrentRequestWork(_) => LocalCaptureAnalysisKind::CurrentRequestWork,
            Self::StatementWork(_) => LocalCaptureAnalysisKind::StatementWork,
            Self::MaintenanceProgress(_) => LocalCaptureAnalysisKind::MaintenanceProgress,
            Self::CompletedSpills(_) => LocalCaptureAnalysisKind::CompletedSpills,
            Self::Storage(_) => LocalCaptureAnalysisKind::Storage,
        }
    }
}

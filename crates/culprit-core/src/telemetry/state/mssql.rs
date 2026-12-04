use super::*;
use crate::telemetry::MssqlDiagnosticFocus;
use crate::telemetry::MssqlFocusedRecipeKind;
/// Native acquisition identities, available before a provider has read its first row.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum MssqlDataset {
    Cdc,
    ChangeFeed,
    BackupHistory,
    ColumnstoreRowgroups,
    TableMemory,
    FullTextPopulations,
    NumaNodes,
    ProcessCpu,
    DatabasePerformanceCounters,
    SuspectPages,
    HyperscaleLogComponents,
    WaitCounters,
    PlanCacheSummary,
    CacheEntryMemory,
    Tuning,
    StatementGrants,
    CurrentRequestMemory,
    PageWaitTargets,
    PageWaitWriters,
    PageTaskHolders,
    TaskSpace,
    MemoryFailures,
    IndexOperations,
    MissingIndexes,
    QueryCompilation,
    CompilerAdmission,
    WorkerStarvation,
    CurrentExecutionProfile,
    CachedRuntime,
    CachedDefinitions,
}
impl MssqlDataset {
    pub(super) fn streams(self) -> &'static [TelemetryStream] {
        match self {
            Self::WaitCounters => &[TelemetryStream::WaitCounterSamples],
            Self::Tuning => &[TelemetryStream::TuningObservations],
            Self::CachedDefinitions => &[TelemetryStream::ObjectDefinitions],
            Self::Cdc
            | Self::ChangeFeed
            | Self::BackupHistory
            | Self::ColumnstoreRowgroups
            | Self::TableMemory
            | Self::FullTextPopulations
            | Self::NumaNodes
            | Self::ProcessCpu
            | Self::DatabasePerformanceCounters
            | Self::SuspectPages
            | Self::HyperscaleLogComponents
            | Self::PlanCacheSummary
            | Self::CacheEntryMemory
            | Self::StatementGrants
            | Self::CurrentRequestMemory
            | Self::PageWaitTargets
            | Self::PageWaitWriters
            | Self::PageTaskHolders
            | Self::TaskSpace
            | Self::MemoryFailures
            | Self::IndexOperations
            | Self::MissingIndexes
            | Self::QueryCompilation
            | Self::CompilerAdmission
            | Self::WorkerStarvation
            | Self::CurrentExecutionProfile
            | Self::CachedRuntime => &[TelemetryStream::OperationalSamples],
        }
    }
}
impl SnapshotDataset {
    pub fn is_cached_runtime(self) -> bool {
        self == Self::Mssql(MssqlDataset::CachedRuntime)
    }

    /// Existing native SQL Server catalog profiles can retain an exact local database acquisition owner.
    /// This is data-shape eligibility, not live platform, permission, role or source admission.
    pub fn is_mssql_database_catalog(self) -> bool {
        matches!(
            self,
            Self::Tables
                | Self::Indexes
                | Self::Mssql(MssqlDataset::IndexOperations)
                | Self::Partitions
                | Self::Columns
                | Self::Statistics
                | Self::ForeignKeys
                | Self::CheckConstraints
                | Self::Objects
                | Self::Triggers
                | Self::Mssql(MssqlDataset::MissingIndexes)
        )
    }
}

impl MssqlDataset {
    pub(in crate::telemetry) fn validate_plain_subject(self, subject: &CollectionSubject) -> Result<()> {
        match self {
            Self::ProcessCpu if !crate::telemetry::mssql::supports_process_cpu_subject(subject) => {
                Err(crate::locate_error!(CollectionStop::InvalidPage.error()))
            }
            Self::HyperscaleLogComponents => {
                subject.require_database()?;
                Ok(())
            }
            Self::CacheEntryMemory
            | Self::ColumnstoreRowgroups
            | Self::TableMemory
            | Self::FullTextPopulations
            | Self::PageWaitWriters
            | Self::PageTaskHolders => Err(crate::locate_error!(CollectionStop::InvalidPage.error())),
            _ => Ok(()),
        }
    }

    pub(in crate::telemetry) fn validate_focused_request(
        self,
        request: &CollectionRequest,
        focus: &SnapshotSelectionFocus,
        partition: Option<&SourcePartition>,
    ) -> Result<()> {
        match (self, focus, partition) {
            (Self::CurrentRequestMemory, SnapshotSelectionFocus::Request(focus), None) => {
                request.subject.require_database()?;
                if !(DiagnosticFocus::Mssql(MssqlDiagnosticFocus::RequestMemory { focus: focus.clone() })).is_valid() {
                    return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
            (Self::CompilerAdmission, SnapshotSelectionFocus::Request(focus), None) => {
                request.subject.require_database()?;
                if !focus.is_compilation_admission_focus() {
                    return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
            (Self::CompilerAdmission, SnapshotSelectionFocus::Request(focus), Some(partition)) => {
                if !focus.is_compilation_admission_focus() {
                    return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                }
                request.validate_shared_participant(focus, partition)?;
            }
            (Self::PageWaitTargets, SnapshotSelectionFocus::Wait(focus), None) => {
                if request.subject != CollectionSubject::Database || !focus.is_valid_for(&request.subject) {
                    return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
            (Self::PageWaitTargets, SnapshotSelectionFocus::Wait(focus), Some(partition)) => {
                if !focus.is_valid_for(&request.subject) {
                    return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                }
                request.validate_shared_participant(focus.participant(), partition)?;
            }
            _ => return Err(crate::locate_error!(CollectionStop::InvalidPage.error())),
        }
        Ok(())
    }

    pub(in crate::telemetry) fn accepts_unscoped_row(
        self,
        row: &crate::Observation,
        source: &CollectionDescription,
    ) -> Result<bool> {
        match self {
            Self::ProcessCpu => Ok(cpu_profile_observation_fits(row, source)),
            Self::NumaNodes if !matches!(&row.body, crate::ObservationBody::CounterSet(sample) if numa_node_candidate(sample)) => {
                Ok(false)
            }
            Self::Cdc | Self::ChangeFeed if !matches!(&row.body, crate::ObservationBody::Engine(fact) if fact.is_change_capture_sample()) => {
                Ok(false)
            }
            _ => unscoped_operational_row_fits(row, source),
        }
    }
}

impl MssqlDataset {
    pub(in crate::telemetry) fn focused_recipe(
        self,
        focus: &SnapshotSelectionFocus,
        partition: Option<&SourcePartition>,
    ) -> Option<FocusedRecipeKind> {
        match (self, focus, partition) {
            (Self::CurrentRequestMemory, SnapshotSelectionFocus::Request(_), None) => {
                Some(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::RequestMemory))
            }
            (Self::CompilerAdmission, SnapshotSelectionFocus::Request(_), _) => {
                Some(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CompilationAdmission))
            }
            (Self::PageWaitTargets, SnapshotSelectionFocus::Wait(_), _) => {
                Some(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait))
            }
            _ => None,
        }
    }
    pub(super) fn permits_plain_capture(self) -> bool {
        !matches!(self, Self::CacheEntryMemory | Self::PageWaitTargets | Self::PageWaitWriters | Self::PageTaskHolders)
    }
    pub(in crate::telemetry) fn partition_verdict(self, source: &CollectionDescription) -> Option<bool> {
        match self {
            Self::WaitCounters if crate::telemetry::mssql::forbids_pool_wait_counters(&source.target) => Some(false),
            Self::ProcessCpu => Some(cpu_profile_header_is_valid(source)),
            Self::NumaNodes => Some(numa_node_header_is_valid(source)),
            Self::SuspectPages | Self::DatabasePerformanceCounters | Self::BackupHistory => Some(false),
            Self::PageWaitTargets
                if matches!(source.observation, SourceObservation::Snapshot { header: None, scope: None, .. }) =>
            {
                Some(false)
            }
            _ => None,
        }
    }
}

impl MssqlDataset {
    pub(super) fn retained_point_family(self) -> Option<RetainedPointFamily> {
        match self {
            Self::DatabasePerformanceCounters | Self::HyperscaleLogComponents => Some(RetainedPointFamily::Commit),
            _ => None,
        }
    }
}

//! Named, synthetic input variations shared by native construction and front-door replay.
//! An expectation is defined once even when both archive and presentation tests check it.
use culprit_model::{LocalizedText, coverage::SourceState, format, t};
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupHistoryCase {
    AzureNative,
    MsdbNative,
    ManagedInstance,
    NullableNative,
    DamagedNative,
    MultipleRecords,
    Empty,
    PermissionDenied,
    Hyperscale,
    UnknownDeployment,
    RowLimited,
}
impl BackupHistoryCase {
    pub const ALL: [Self; 11] = [
        Self::AzureNative,
        Self::MsdbNative,
        Self::ManagedInstance,
        Self::NullableNative,
        Self::DamagedNative,
        Self::MultipleRecords,
        Self::Empty,
        Self::PermissionDenied,
        Self::Hyperscale,
        Self::UnknownDeployment,
        Self::RowLimited,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockingCase {
    Matched,
    UnverifiedOriginal,
    IdleOwner,
    PreparedOwner,
    HiddenOwner,
    LookupLimited,
    RequestChanged,
    RequestMissing,
    ParticipantGone,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdcCase {
    ErrorAndProgress,
    NoRetainedErrors,
    Disabled,
    PermissionDenied,
    Secondary,
    Unsupported,
    PartialErrors,
    UnknownFlag,
    FailedScans,
}
impl CdcCase {
    pub const ALL: [Self; 9] = [
        Self::ErrorAndProgress,
        Self::NoRetainedErrors,
        Self::Disabled,
        Self::PermissionDenied,
        Self::Secondary,
        Self::Unsupported,
        Self::PartialErrors,
        Self::UnknownFlag,
        Self::FailedScans,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeFeedCase {
    ProgressAndError,
    Empty,
    PermissionDenied,
    UnknownPermission,
    Unsupported,
    ScanFailure,
    PartialErrors,
    NativeNulls,
    UnknownTask,
    Secondary,
}
impl ChangeFeedCase {
    pub const ALL: [Self; 10] = [
        Self::ProgressAndError,
        Self::Empty,
        Self::PermissionDenied,
        Self::UnknownPermission,
        Self::Unsupported,
        Self::ScanFailure,
        Self::PartialErrors,
        Self::NativeNulls,
        Self::UnknownTask,
        Self::Secondary,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnstoreRowgroupCase {
    States,
    NativeNull,
    Nonclustered,
    ReadOnly,
    Partial,
    Empty,
    Denied,
}
impl ColumnstoreRowgroupCase {
    pub const ALL: [Self; 7] =
        [Self::States, Self::NativeNull, Self::Nonclustered, Self::ReadOnly, Self::Partial, Self::Empty, Self::Denied];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatabasePropertiesCase {
    Exact,
    AzureCatalogNamespace,
    CatalogCreatedUnknown,
    NotInAvailabilityGroup,
    LocalPrimary,
    LocalSecondary,
    NativeLocalRoleNull,
    LocalRolePermissionDenied,
    LocalRoleUnsupported,
    Encrypted,
    LedgerEnabled,
    ChangeFeedEnabled,
    Published,
    Subscribed,
    MergePublished,
    Distributor,
    AcceleratedRecoveryEnabled,
    PartiallyContained,
    AutoShrinkEnabled,
    BrokerEnabled,
    Standby,
    DelayedDurabilityAllowed,
    DelayedDurabilityForced,
    ReadOnlyConnection,
    UnknownValues,
    NoRecordedCheckDb,
    UnknownCodes,
    NativePartial,
    Denied,
    NotApplicable,
}
impl DatabasePropertiesCase {
    pub const ALL: [Self; 30] = [
        Self::Exact,
        Self::AzureCatalogNamespace,
        Self::CatalogCreatedUnknown,
        Self::NotInAvailabilityGroup,
        Self::LocalPrimary,
        Self::LocalSecondary,
        Self::NativeLocalRoleNull,
        Self::LocalRolePermissionDenied,
        Self::LocalRoleUnsupported,
        Self::Encrypted,
        Self::LedgerEnabled,
        Self::ChangeFeedEnabled,
        Self::Published,
        Self::Subscribed,
        Self::MergePublished,
        Self::Distributor,
        Self::AcceleratedRecoveryEnabled,
        Self::PartiallyContained,
        Self::AutoShrinkEnabled,
        Self::BrokerEnabled,
        Self::Standby,
        Self::DelayedDurabilityAllowed,
        Self::DelayedDurabilityForced,
        Self::ReadOnlyConnection,
        Self::UnknownValues,
        Self::NoRecordedCheckDb,
        Self::UnknownCodes,
        Self::NativePartial,
        Self::Denied,
        Self::NotApplicable,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FullTextPopulationCase {
    Processing,
    Stopped,
    Aborted,
    UnknownStatus,
    NativeNull,
    Partial,
    Empty,
    Denied,
    Unsupported,
}
impl FullTextPopulationCase {
    pub const ALL: [Self; 9] = [
        Self::Processing,
        Self::Stopped,
        Self::Aborted,
        Self::UnknownStatus,
        Self::NativeNull,
        Self::Partial,
        Self::Empty,
        Self::Denied,
        Self::Unsupported,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GaleraCase {
    Queued,
    Zero,
    NativeNulls,
    MissingVariable,
    Disconnected,
    NonPrimary,
    Disabled,
    UnknownConfiguration,
    UnsupportedLayout,
    Denied,
    Partial,
}
impl GaleraCase {
    pub const ALL: [Self; 11] = [
        Self::Queued,
        Self::Zero,
        Self::NativeNulls,
        Self::MissingVariable,
        Self::Disconnected,
        Self::NonPrimary,
        Self::Disabled,
        Self::UnknownConfiguration,
        Self::UnsupportedLayout,
        Self::Denied,
        Self::Partial,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantOutputCase {
    Qualified,
    SharedLoginEstablished,
    NegativeMarsPeer,
    UnknownOwner,
    MissingStatementIdentity,
    MissingResource,
    SqlUnavailable,
}
impl GrantOutputCase {
    pub const ALL: [Self; 7] = [
        Self::Qualified,
        Self::SharedLoginEstablished,
        Self::NegativeMarsPeer,
        Self::UnknownOwner,
        Self::MissingStatementIdentity,
        Self::MissingResource,
        Self::SqlUnavailable,
    ];
    pub fn key(self) -> &'static str {
        match self {
            Self::Qualified => "qualified",
            Self::SharedLoginEstablished => "shared_login",
            Self::NegativeMarsPeer => "negative_mars_peer",
            Self::UnknownOwner => "unknown_owner",
            Self::MissingStatementIdentity => "missing_statement_identity",
            Self::MissingResource => "missing_resource",
            Self::SqlUnavailable => "sql_unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupReplicationCase {
    Queued,
    OnlineZero,
    NativeNulls,
    Recovering,
    MemberError,
    Unreachable,
    Empty,
    StatisticsDenied,
    MembersDenied,
    Disabled,
    UnsupportedLayout,
    Partial,
}
impl GroupReplicationCase {
    pub const ALL: [Self; 12] = [
        Self::Queued,
        Self::OnlineZero,
        Self::NativeNulls,
        Self::Recovering,
        Self::MemberError,
        Self::Unreachable,
        Self::Empty,
        Self::StatisticsDenied,
        Self::MembersDenied,
        Self::Disabled,
        Self::UnsupportedLayout,
        Self::Partial,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexConfigurationCase {
    Mixed,
    Heap,
    NativeNulls,
    UnavailableColumn,
    Partial,
    UnknownCode,
    Denied,
    NoRows,
}
impl IndexConfigurationCase {
    pub const ALL: [Self; 8] = [
        Self::Mixed,
        Self::Heap,
        Self::NativeNulls,
        Self::UnavailableColumn,
        Self::Partial,
        Self::UnknownCode,
        Self::Denied,
        Self::NoRows,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexedViewsCase {
    Present,
    Empty,
    Partial,
    Denied,
    UsageNotCollected,
    TableOnly,
}
impl IndexedViewsCase {
    pub const ALL: [Self; 6] =
        [Self::Present, Self::Empty, Self::Partial, Self::Denied, Self::UsageNotCollected, Self::TableOnly];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessCpuCase {
    Exact,
    Zero,
    Null,
    Partial,
    Denied,
}
impl ProcessCpuCase {
    pub const ALL: [Self; 5] = [Self::Exact, Self::Zero, Self::Null, Self::Partial, Self::Denied];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstanceResourceCase {
    Exact,
    Zero,
    Unreported,
    Pressure,
    Truncated,
    UnknownFlags,
    Denied,
}
impl InstanceResourceCase {
    pub const ALL: [Self; 7] =
        [Self::Exact, Self::Zero, Self::Unreported, Self::Pressure, Self::Truncated, Self::UnknownFlags, Self::Denied];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessCpuIntervalCase {
    Exact,
    ManyPools,
    Zero,
    Reset,
    Capacity,
    Roster,
    Decreased,
    PartialPools,
    HistoryDenied,
    LinuxIdle,
    UnknownPlatform,
    NullTotal,
    Restart,
    HistoryZero,
    HistoryIncompatible,
    HistoryMissingIdle,
    HistoryOutOfRange,
    PartialHistory,
}
impl ProcessCpuIntervalCase {
    pub const ALL: [Self; 18] = [
        Self::Exact,
        Self::ManyPools,
        Self::Zero,
        Self::Reset,
        Self::Capacity,
        Self::Roster,
        Self::Decreased,
        Self::PartialPools,
        Self::HistoryDenied,
        Self::LinuxIdle,
        Self::UnknownPlatform,
        Self::NullTotal,
        Self::Restart,
        Self::HistoryZero,
        Self::HistoryIncompatible,
        Self::HistoryMissingIdle,
        Self::HistoryOutOfRange,
        Self::PartialHistory,
    ];
    pub fn comparable(self) -> bool {
        matches!(
            self,
            Self::Exact
                | Self::ManyPools
                | Self::Zero
                | Self::HistoryDenied
                | Self::LinuxIdle
                | Self::UnknownPlatform
                | Self::HistoryZero
                | Self::HistoryIncompatible
                | Self::HistoryMissingIdle
                | Self::HistoryOutOfRange
                | Self::PartialHistory
        )
    }
    /// Fixed expectations for the controlled native records, independent of the production calculation.
    pub fn expected_history_other_percent(self) -> Option<u32> {
        match self {
            Self::HistoryDenied
            | Self::LinuxIdle
            | Self::UnknownPlatform
            | Self::HistoryIncompatible
            | Self::HistoryMissingIdle
            | Self::HistoryOutOfRange => None,
            Self::HistoryZero => Some(0),
            _ => Some(40),
        }
    }
    pub fn history_values(self) -> (Option<&'static str>, Option<&'static str>) {
        match self {
            Self::LinuxIdle => (Some("10"), Some("0")),
            Self::HistoryZero => (Some("10"), Some("90")),
            Self::HistoryIncompatible => (Some("60"), Some("50")),
            Self::HistoryMissingIdle => (Some("10"), None),
            Self::HistoryOutOfRange => (Some("180"), Some("-1")),
            _ => (Some("10"), Some("50")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchedulerCase {
    Exact,
    MeasuredZero,
    NativeNull,
    ColumnUnavailable,
    NativePartial,
    UnqualifiedOwner,
    Denied,
    Limited,
    Sql2019Layout,
    Sql2022Layout,
    ModernNulls,
    SpinlockRawPositive,
}
impl SchedulerCase {
    pub const ALL: [Self; 12] = [
        Self::Exact,
        Self::MeasuredZero,
        Self::NativeNull,
        Self::ColumnUnavailable,
        Self::NativePartial,
        Self::UnqualifiedOwner,
        Self::Denied,
        Self::Limited,
        Self::Sql2019Layout,
        Self::Sql2022Layout,
        Self::ModernNulls,
        Self::SpinlockRawPositive,
    ];
}

#[derive(Clone, Copy, Debug)]
pub enum JobsCase {
    Failed,
    Running,
    Unfinished,
    ErrorsOnly,
    DuplicateState,
    OwnerFilteredEmpty,
    Empty,
    Unavailable,
    ExtensionMissing,
    Limited,
    AggregateConfiguration,
    AggregateNameMatchesCurrentJob,
    MaterializationDeadline,
}
impl JobsCase {
    pub const ALL: &[Self] = &[
        Self::Failed,
        Self::Running,
        Self::Unfinished,
        Self::ErrorsOnly,
        Self::DuplicateState,
        Self::OwnerFilteredEmpty,
        Self::Empty,
        Self::Unavailable,
        Self::ExtensionMissing,
        Self::Limited,
        Self::AggregateConfiguration,
        Self::AggregateNameMatchesCurrentJob,
        Self::MaterializationDeadline,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaintenanceBlockingCase {
    Matched,
    UnverifiedOriginal,
    LaterDifferentOwner,
    SamePidNewGeneration,
    ProgressUnavailable,
    BlockingUnavailable,
    BlockingLimited,
    MismatchedOriginal,
    ChangedCurrentEpoch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedInstanceResourceCase {
    Complete,
    Partial,
    Denied,
    Unsupported,
    NoRows,
    NativeNull,
    CpuUnsupported,
}
impl ManagedInstanceResourceCase {
    pub const ALL: [Self; 7] = [
        Self::Complete,
        Self::Partial,
        Self::Denied,
        Self::Unsupported,
        Self::NoRows,
        Self::NativeNull,
        Self::CpuUnsupported,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryClerkCase {
    SharedInstance,
    Exact,
    MeasuredZero,
    Unreported,
    NativePartial,
    UnqualifiedMember,
    Denied,
}
impl MemoryClerkCase {
    pub const ALL: [Self; 7] = [
        Self::SharedInstance,
        Self::Exact,
        Self::MeasuredZero,
        Self::Unreported,
        Self::NativePartial,
        Self::UnqualifiedMember,
        Self::Denied,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataQueueCase {
    Observed,
    MissingSql,
    IdleHolder,
    DifferentRelation,
    DifferentPoint,
    UnknownMode,
    MixedMode,
    ParallelGroup,
    LockPrefix,
    OwnerPrefix,
    ReusedOwner,
    RequestChanged,
    PermissionLimited,
    UnverifiedOriginal,
    PreparedOwner,
    NoNativeDetails,
}

#[derive(Clone, Copy, Debug)]
pub enum MssqlAgentJobsCase {
    Failed,
    Succeeded,
    Retry,
    Cancelled,
    InProgress,
    NullServiceStatus,
    OrphanHistory,
    Empty,
    OwnerFilteredEmpty,
    Denied,
    ChangedLayout,
    AgentRestart,
    AzureNotApplicable,
}
impl MssqlAgentJobsCase {
    pub const ALL: &[Self] = &[
        Self::Failed,
        Self::Succeeded,
        Self::Retry,
        Self::Cancelled,
        Self::InProgress,
        Self::NullServiceStatus,
        Self::OrphanHistory,
        Self::Empty,
        Self::OwnerFilteredEmpty,
        Self::Denied,
        Self::ChangedLayout,
        Self::AgentRestart,
        Self::AzureNotApplicable,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MssqlMetadataQueueCase {
    Observed,
    RunningHolder,
    MissingSql,
    NoLabel,
    CoexistingOwnerPoint,
    DifferentObject,
    DifferentSubtype,
    DifferentDescription,
    DifferentPartition,
    DifferentSettlement,
    UnknownMode,
    MixedMode,
    Convert,
    Mars,
    UnknownRoster,
    LockPrefix,
    OwnerPrefix,
    ReusedTransaction,
    EndedRequest,
    MissingObjectGeneration,
    MissingNativeEdge,
    DuplicateRequested,
    PermissionDenied,
}

#[derive(Clone, Copy, Debug)]
pub enum MysqlEventsCase {
    Disabled,
    Enabled,
    ReplicaDisabled,
    UnknownAndNull,
    Partial,
    Unavailable,
    Empty,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataLockContextCase {
    Mysql,
    Mariadb,
    MixedTickets,
    MissingSql,
    UnknownEvent,
    UnknownTransaction,
    Prefix,
    ChangedTicket,
    EndedRequest,
    OtherObject,
    UnknownMode,
    Convert,
}
impl MetadataLockContextCase {
    pub const ALL: &'static [Self] = &[
        Self::Mysql,
        Self::Mariadb,
        Self::MixedTickets,
        Self::MissingSql,
        Self::UnknownEvent,
        Self::UnknownTransaction,
        Self::Prefix,
        Self::ChangedTicket,
        Self::EndedRequest,
        Self::OtherObject,
        Self::UnknownMode,
        Self::Convert,
    ];
    pub fn has_candidates(self) -> bool {
        matches!(self, Self::Mysql | Self::Mariadb | Self::MixedTickets | Self::MissingSql | Self::UnknownTransaction)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumaNodeCase {
    Exact,
    Zero,
    NativeNull,
    ColumnUnavailable,
    CpuDenied,
    MemoryDenied,
    BothDenied,
    PartialMemory,
    Limited,
}
impl NumaNodeCase {
    pub const ALL: [Self; 9] = [
        Self::Exact,
        Self::Zero,
        Self::NativeNull,
        Self::ColumnUnavailable,
        Self::CpuDenied,
        Self::MemoryDenied,
        Self::BothDenied,
        Self::PartialMemory,
        Self::Limited,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputBlockingCaseFixture {
    Mssql,
    PgRelation,
    PgSessionOnly,
    OtherWait,
    UnrelatedOutput,
    Mars,
    UnknownRoster,
    MissingStatement,
    ChangedOwner,
    Ended,
    Partial,
    Parallel,
    LockPrefix,
    MissingDetails,
    MissingSql,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatabasePerformanceCounterCase {
    Exact,
    UnknownNativeType,
    Partial,
    Denied,
}
impl DatabasePerformanceCounterCase {
    pub const ALL: [Self; 4] = [Self::Exact, Self::UnknownNativeType, Self::Partial, Self::Denied];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PerformanceCounterCase {
    Exact,
    MeasuredZero,
    MissingFields,
    UnknownNativeType,
    NativePartial,
    ClockUnavailable,
    Denied,
}
impl PerformanceCounterCase {
    pub const ALL: [Self; 7] = [
        Self::Exact,
        Self::MeasuredZero,
        Self::MissingFields,
        Self::UnknownNativeType,
        Self::NativePartial,
        Self::ClockUnavailable,
        Self::Denied,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceGovernorCounterCase {
    Exact,
    Zero,
    Unmapped,
    Partial,
    UnknownNativeType,
    Denied,
    NoRows,
}
impl ResourceGovernorCounterCase {
    pub const ALL: [Self; 7] =
        [Self::Exact, Self::Zero, Self::Unmapped, Self::Partial, Self::UnknownNativeType, Self::Denied, Self::NoRows];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolSettingsCase {
    Exact,
    SingleDatabase,
    PooledDatabase,
    MembershipDenied,
    MembershipUnavailable,
    NullValues,
    ZeroValues,
    NativePartial,
    Denied,
    MissingLayout,
}
impl PoolSettingsCase {
    pub const ALL: [Self; 10] = [
        Self::Exact,
        Self::SingleDatabase,
        Self::PooledDatabase,
        Self::MembershipDenied,
        Self::MembershipUnavailable,
        Self::NullValues,
        Self::ZeroValues,
        Self::NativePartial,
        Self::Denied,
        Self::MissingLayout,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryCohortCase {
    PlanVariation,
    ConvergedPlans,
    UnknownCohort,
    OtherContext,
    OtherObject,
    OtherLifetime,
    OtherOutcome,
    FutureOutcome,
    OtherReplica,
    OtherNativeDimension,
    MissingPlan,
    RestrictedStatement,
    HealthyVariantFamily,
}

#[derive(Clone, Copy, Debug)]
pub enum ReplicationCase {
    PostgresSender,
    PostgresStandbyPaused,
    PostgresStandbyRequested,
    PostgresSlots,
    PostgresLegacySlot,
    MySqlChannel,
    MySqlPurgedGtids,
    MariaDbChannel,
    MssqlAvailabilityGroup,
    MssqlGeoLink,
    MssqlHyperscale,
    MssqlHyperscaleNulls,
    MssqlHyperscalePartial,
    MssqlHyperscaleUnavailable,
    MssqlAzureLocalState,
    MssqlAzureLocalNulls,
    MssqlAzureLocalUnavailable,
    MssqlAzureLocalAndTopology,
    Partial,
    Empty,
    Unavailable,
    NotApplicable,
    UnqualifiedOwner,
}

impl ReplicationCase {
    pub const ALL: &[Self] = &[
        Self::PostgresSender,
        Self::PostgresStandbyPaused,
        Self::PostgresStandbyRequested,
        Self::PostgresSlots,
        Self::PostgresLegacySlot,
        Self::MySqlChannel,
        Self::MySqlPurgedGtids,
        Self::MariaDbChannel,
        Self::MssqlAvailabilityGroup,
        Self::MssqlGeoLink,
        Self::MssqlHyperscale,
        Self::MssqlHyperscaleNulls,
        Self::MssqlHyperscalePartial,
        Self::MssqlHyperscaleUnavailable,
        Self::MssqlAzureLocalState,
        Self::MssqlAzureLocalNulls,
        Self::MssqlAzureLocalUnavailable,
        Self::MssqlAzureLocalAndTopology,
        Self::Partial,
        Self::Empty,
        Self::Unavailable,
        Self::NotApplicable,
        Self::UnqualifiedOwner,
    ];
}

#[derive(Clone, Copy, Debug)]
pub enum RecentClientCase {
    IdlePool,
    Mars,
    Boundary,
    ExcludedAndUnknown,
    Subset,
    Partial,
    ConflictingMars,
    UnknownCounters,
    Empty,
    EmptySubset,
}
impl RecentClientCase {
    pub const ALL: [Self; 10] = [
        Self::IdlePool,
        Self::Mars,
        Self::Boundary,
        Self::ExcludedAndUnknown,
        Self::Subset,
        Self::Partial,
        Self::ConflictingMars,
        Self::UnknownCounters,
        Self::Empty,
        Self::EmptySubset,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::IdlePool => "recent-idle",
            Self::Mars => "recent-mars",
            Self::Boundary => "recent-boundary",
            Self::ExcludedAndUnknown => "recent-excluded-unknown",
            Self::Subset => "recent-subset",
            Self::Partial => "recent-partial",
            Self::ConflictingMars => "recent-conflict",
            Self::UnknownCounters => "recent-unknown-totals",
            Self::Empty => "recent-empty",
            Self::EmptySubset => "recent-empty-subset",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum SessionCensusCase {
    Idle,
    Dormant,
    Mars,
    Unknown,
    Partial,
    Unavailable,
    Empty,
    PostgresSharedLabels,
    GroupedClients,
    ContradictoryMars,
    GroupUnknownTotals,
    NativeSignedElapsed,
    IdleConnection,
    IdleConnectionMissing,
    IdleConnectionScopeUnavailable,
    IdleConnectionAmbiguous,
    IdleConnectionVisibilityUnknown,
    IdleConnectionVisibilityDenied,
    PostgresWorker,
    MysqlShared,
    MysqlSwitched,
    MysqlWorker,
}
impl SessionCensusCase {
    pub const ALL: [Self; 22] = [
        Self::Idle,
        Self::Dormant,
        Self::Mars,
        Self::Unknown,
        Self::Partial,
        Self::Unavailable,
        Self::Empty,
        Self::PostgresSharedLabels,
        Self::GroupedClients,
        Self::ContradictoryMars,
        Self::GroupUnknownTotals,
        Self::NativeSignedElapsed,
        Self::IdleConnection,
        Self::IdleConnectionMissing,
        Self::IdleConnectionScopeUnavailable,
        Self::IdleConnectionAmbiguous,
        Self::IdleConnectionVisibilityUnknown,
        Self::IdleConnectionVisibilityDenied,
        Self::PostgresWorker,
        Self::MysqlShared,
        Self::MysqlSwitched,
        Self::MysqlWorker,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageCase {
    Exact,
    ReadOnlyOffline,
    Unknown,
    Partial,
    Denied,
    SharedTempdbLog,
    SharedTempdbLogUnknown,
    SharedTempdbLogPartial,
    SharedTempdbLogDenied,
    FileCensus,
    FileCensusUnknownUsage,
    FileCensusUnknownBasis,
    FileCensusPartial,
    FileCensusDenied,
    FileCensusLogDenied,
    FileCensusLarge,
}
impl StorageCase {
    pub const ALL: [Self; 16] = [
        Self::Exact,
        Self::ReadOnlyOffline,
        Self::Unknown,
        Self::Partial,
        Self::Denied,
        Self::SharedTempdbLog,
        Self::SharedTempdbLogUnknown,
        Self::SharedTempdbLogPartial,
        Self::SharedTempdbLogDenied,
        Self::FileCensus,
        Self::FileCensusUnknownUsage,
        Self::FileCensusUnknownBasis,
        Self::FileCensusPartial,
        Self::FileCensusDenied,
        Self::FileCensusLogDenied,
        Self::FileCensusLarge,
    ];
}

pub const ACQUISITION_TIME: &str = "2020-01-01T12:00:00.500000001Z";
const NATIVE_LOCAL_TIME: &str = "2019-12-30T15:00:00.123";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspectPageHistoryCase {
    Empty,
    RepairedOnly,
    Active,
    NativeTimeUnknown,
    Partial,
    Denied,
    Unsupported,
}
impl SuspectPageHistoryCase {
    pub const ALL: [Self; 7] = [
        Self::Empty,
        Self::RepairedOnly,
        Self::Active,
        Self::NativeTimeUnknown,
        Self::Partial,
        Self::Denied,
        Self::Unsupported,
    ];

    pub fn counts(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Empty => Some(("0", "0")),
            Self::RepairedOnly => Some(("0", "3")),
            Self::Active | Self::NativeTimeUnknown | Self::Partial => Some(("2", "4")),
            Self::Denied | Self::Unsupported => None,
        }
    }

    pub fn native_time(self) -> Option<&'static str> {
        match self {
            Self::Active | Self::Partial => Some(NATIVE_LOCAL_TIME),
            _ => None,
        }
    }

    /// Compare the declared read's section to the pre-cut renderer's wording and order.
    /// In this singleton fixture, incomplete readback means the point itself could not be verified.
    pub fn assert_section(self, section: &Value, read_complete: bool) {
        let counts = self.counts().filter(|_| read_complete);
        let source_state = match self {
            Self::Denied | Self::Unsupported => SourceState::Unavailable,
            _ if !read_complete || self == Self::Partial => SourceState::Partial,
            _ => SourceState::Collected,
        };
        let reason = match self {
            Self::Denied => Some(t!("view.suspect_pages.permission")),
            Self::Unsupported => Some(t!("view.suspect_pages.unsupported")),
            _ => None,
        };
        let summary = counts.map_or_else(
            || t!("view.suspect_pages.unavailable"),
            |(active, retained)| {
                t!(
                    "view.suspect_pages.recorded",
                    active = format::digits(active.to_owned()),
                    retained = format::digits(retained.to_owned()),
                )
            },
        );
        let mut limitations = vec![
            t!("view.suspect_pages.limit.scope"),
            t!("view.suspect_pages.limit.incarnation"),
            t!("view.suspect_pages.limit.editable"),
            t!("view.suspect_pages.limit.capacity"),
            t!("view.suspect_pages.limit.zero"),
            t!("view.suspect_pages.limit.time"),
        ];
        if !read_complete || self == Self::Partial {
            limitations.push(t!("view.suspect_pages.limit.read"));
        }
        let text = |value: &Value| serde_json::from_value::<LocalizedText>(value.clone()).unwrap().to_string();
        assert_eq!(text(&section["title"]), t!("view.suspect_pages.title"), "{self:?}");
        assert_eq!(text(&section["summary"]), summary, "{self:?}");
        assert_eq!(section["source_state"], json!(source_state), "{self:?}");
        assert_eq!(section["read_complete"], json!(read_complete), "{self:?}");
        assert_eq!(section["active_rows"], json!(counts.map(|(active, _)| active)), "{self:?}");
        assert_eq!(section["retained_rows"], json!(counts.map(|(_, retained)| retained)), "{self:?}");
        assert_eq!(section["observed_at"], json!(counts.map(|_| ACQUISITION_TIME)), "{self:?}");
        assert_eq!(
            section["last_reported_time_without_offset"],
            json!(counts.and_then(|_| self.native_time())),
            "{self:?}"
        );
        assert_eq!(section.get("unavailable_reason").filter(|value| !value.is_null()).map(text), reason, "{self:?}");
        assert_eq!(
            section["limitations"].as_array().unwrap().iter().map(text).collect::<Vec<_>>(),
            limitations,
            "{self:?}"
        );
    }

    pub fn assert_public_section(self, section: &Value, read_complete: bool) {
        let header = &section["header"];
        let counts = self.counts().filter(|_| read_complete);
        let source_state = match self {
            Self::Denied | Self::Unsupported => SourceState::Unavailable,
            _ if !read_complete || self == Self::Partial => SourceState::Partial,
            _ => SourceState::Collected,
        };
        let field = |key| {
            section["body"]["values"]
                .as_array()
                .unwrap()
                .iter()
                .find(|value| value["key"] == key)
                .map(|value| value["cell"]["text"].clone())
                .unwrap_or(Value::Null)
        };
        let as_value = |key| field(key).get("text").cloned().unwrap_or(Value::Null);
        assert_eq!(header["id"], culprit_core::source_id::SUSPECT_PAGES);
        assert_eq!(header["status"], json!(source_state));
        assert_eq!(header["observed_rows"], json!(counts.map(|_| 1)));
        assert_eq!(header["sources"], json!([{"source":culprit_core::source_id::SUSPECT_PAGES,"state":source_state}]));
        self.assert_section(
            &json!({
                "title": header["title"],
                "summary": section["body"]["summary"],
                "source_state": header["sources"][0]["state"],
                "read_complete": read_complete,
                "active_rows": as_value("active_rows"),
                "retained_rows": as_value("retained_rows"),
                "observed_at": as_value("observed_at"),
                "last_reported_time_without_offset": as_value("last_active_at"),
                "unavailable_reason": header["unavailable_reasons"][0]["message"],
                "limitations": header["limitations"],
            }),
            read_complete,
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableFullTextCase {
    Enabled,
    Disabled,
    NativeNulls,
    Absent,
    Unsupported,
    Denied,
    Unknown,
    Partial,
    SourceDenied,
}
impl TableFullTextCase {
    pub const ALL: [Self; 9] = [
        Self::Enabled,
        Self::Disabled,
        Self::NativeNulls,
        Self::Absent,
        Self::Unsupported,
        Self::Denied,
        Self::Unknown,
        Self::Partial,
        Self::SourceDenied,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableMemoryCase {
    Exact,
    Zero,
    NativeNulls,
    MissingRow,
    Denied,
    Unsupported,
    NotApplicable,
    Partial,
    ReadOnly,
}
impl TableMemoryCase {
    pub const ALL: [Self; 9] = [
        Self::Exact,
        Self::Zero,
        Self::NativeNulls,
        Self::MissingRow,
        Self::Denied,
        Self::Unsupported,
        Self::NotApplicable,
        Self::Partial,
        Self::ReadOnly,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableTemporalCase {
    Ordinary,
    History,
    SystemVersioned,
    Infinite,
    NativeNulls,
    MixedAvailability,
    Unsupported,
    Partial,
    SourceDenied,
}
impl TableTemporalCase {
    pub const ALL: [Self; 9] = [
        Self::Ordinary,
        Self::History,
        Self::SystemVersioned,
        Self::Infinite,
        Self::NativeNulls,
        Self::MixedAvailability,
        Self::Unsupported,
        Self::Partial,
        Self::SourceDenied,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TempdbMetadataMemoryCase {
    Reserved,
    Disabled,
    Unknown,
    NativePartial,
}
impl TempdbMetadataMemoryCase {
    pub const ALL: [Self; 4] = [Self::Reserved, Self::Disabled, Self::Unknown, Self::NativePartial];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolWaitCounterCase {
    GeneralPurpose,
    BusinessCritical,
    Hyperscale,
    UnknownTier,
    VisibilityUnknown,
    Denied,
    NativePartial,
    Empty,
}
impl PoolWaitCounterCase {
    pub const ALL: [Self; 8] = [
        Self::GeneralPurpose,
        Self::BusinessCritical,
        Self::Hyperscale,
        Self::UnknownTier,
        Self::VisibilityUnknown,
        Self::Denied,
        Self::NativePartial,
        Self::Empty,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitCounterCase {
    Exact,
    InconsistentSignal,
    NativePartial,
    Empty,
    Denied,
}
impl WaitCounterCase {
    pub const ALL: [Self; 5] = [Self::Exact, Self::InconsistentSignal, Self::NativePartial, Self::Empty, Self::Denied];
}

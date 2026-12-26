//! Wire identities used to request a native read. Knowledge owns their read and admission rules.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MssqlChangeCaptureFamily {
    Cdc,
    ChangeFeed,
}
/// Native acquisition identities, available before a provider has read its first row.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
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
/// The sections that are only labels and values. Knowledge says in one table what each of them is made of.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum LabelledSection {
    SuspectPages,
    ConfiguredLogRates,
    HyperscaleLogComponents,
    MemoryClerks,
    TempdbMetadataMemory,
    PoolSettings,
}

impl LabelledSection {
    pub const ALL: &'static [Self] = &[
        Self::SuspectPages,
        Self::ConfiguredLogRates,
        Self::HyperscaleLogComponents,
        Self::MemoryClerks,
        Self::TempdbMetadataMemory,
        Self::PoolSettings,
    ];
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub enum MssqlFocusedRecipeKind {
    PageWait,
    PageWaitWriters,
    PageTaskHolders,
    RequestMemory,
    CompilationAdmission,
    PageWaitTasks,
    CacheEntryMemory,
    TableMemory,
    ColumnstoreRowgroups,
    FullTextPopulations,
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum MssqlQuestion {
    CompilationHistory,
    HyperscaleLogComponents,
    TemporarySpaceContributors,
    WorkerStarvation,
    RelationalInputContext,
    CurrentExecutionProfile,
    OutputGrantRetention,
    StatementDefinitions,
}

impl MssqlQuestion {
    pub const ALL: &'static [Self] = &[
        Self::CompilationHistory,
        Self::HyperscaleLogComponents,
        Self::TemporarySpaceContributors,
        Self::WorkerStarvation,
        Self::RelationalInputContext,
        Self::CurrentExecutionProfile,
        Self::OutputGrantRetention,
        Self::StatementDefinitions,
    ];
}

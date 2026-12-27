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
    BlockingStatements,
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
/// A section of labels and values whose saved capture a scan can carry beside what it read itself.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum LabelledSection {
    HyperscaleLogComponents,
    MemoryClerks,
    TempdbMetadataMemory,
}

impl LabelledSection {
    pub const ALL: &'static [Self] = &[Self::HyperscaleLogComponents, Self::MemoryClerks, Self::TempdbMetadataMemory];
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub enum MssqlFocusedRecipeKind {
    BlockingStatements,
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

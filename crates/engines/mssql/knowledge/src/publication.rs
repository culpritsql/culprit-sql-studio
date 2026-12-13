//! Public SQL Server context contains coverage and the observed role, never the identity proof.
use crate::{
    agent_jobs::MssqlAgentJobsMetadata,
    resources::readable_history::{MssqlReadableResourceLimitation, MssqlResourceReplicaRole},
};
use culprit_model::coverage::StateSourceCoverage;
use culprit_mssql_portable::reports::{
    backup::MssqlBackupHistoryScope, full_text::MssqlFullTextPopulationMetadata,
    managed_instance::MssqlManagedInstanceResourceLayout, table_memory::MssqlTableMemoryMetadata,
};
use culprit_protocol::SampleHistoryDescription;
use culprit_protocol::StateSnapshotDescription;
use serde::Serialize;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum LocalPointKind {
    SuspectPagesContext,
    DatabasePerformanceCountersContext,
    #[serde(rename = "mssql-replication-context")]
    Replication,
}

#[derive(Serialize)]
pub struct LocalPoint<'a, D> {
    kind: LocalPointKind,
    data: PointData<'a, D>,
}

#[derive(Serialize)]
struct PointData<'a, D> {
    snapshot: &'a StateSnapshotDescription<D>,
    database_writable: bool,
}

impl LocalPointKind {
    pub(crate) fn with_snapshot<D>(
        self,
        snapshot: &StateSnapshotDescription<D>,
        database_writable: bool,
    ) -> LocalPoint<'_, D> {
        LocalPoint { kind: self, data: PointData { snapshot, database_writable } }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
pub(crate) enum PublishedHistory<'a> {
    MssqlReadableResourcesContext {
        history: &'a SampleHistoryDescription,
        observed_role: Option<MssqlResourceReplicaRole>,
        limitations: Vec<MssqlReadableResourceLimitation>,
    },
    MssqlManagedInstanceResources {
        from: &'a str,
        until: &'a str,
        observed_at: &'a str,
        native_engine_edition: i64,
        coverage: &'a StateSourceCoverage,
        native_rows: u32,
        layout: &'a MssqlManagedInstanceResourceLayout,
    },
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
pub(crate) enum PublishedSnapshot<'a, D> {
    PageWaitTargetsContext {
        snapshot: &'a StateSnapshotDescription<D>,
        database_writable: Option<bool>,
        original_activity_key: Option<String>,
    },
    BackupHistory {
        snapshot: &'a StateSnapshotDescription<D>,
        scope: &'a MssqlBackupHistoryScope,
        database_writable: bool,
    },
    MssqlAgentJobs {
        snapshot: &'a StateSnapshotDescription<D>,
        metadata: &'a MssqlAgentJobsMetadata,
    },
    MssqlPoolCurrentContext {
        snapshot: &'a StateSnapshotDescription<D>,
    },
    MssqlPoolSettingsContext {
        snapshot: &'a StateSnapshotDescription<D>,
    },
    TableMemoryContext {
        snapshot: &'a StateSnapshotDescription<D>,
        target_key: String,
        metadata: &'a MssqlTableMemoryMetadata,
        database_writable: bool,
    },
    ColumnstoreRowgroupsContext {
        snapshot: &'a StateSnapshotDescription<D>,
        target_key: String,
        index_type: u8,
        database_writable: bool,
    },
    FullTextPopulationsContext {
        snapshot: &'a StateSnapshotDescription<D>,
        metadata: &'a MssqlFullTextPopulationMetadata,
        target_key: String,
        database_writable: bool,
    },
    CacheEntryMemoryContext {
        snapshot: &'a StateSnapshotDescription<D>,
        focus_key: String,
    },
    #[serde(untagged)]
    LocalPoint(LocalPoint<'a, D>),
}

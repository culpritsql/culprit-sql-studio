//! Public SQL Server context contains coverage and the observed role, never the identity proof.
use crate::request_work::page_waits::{PageWaitRelation, PageWaitRequestState, focus::ActivityWaitFocusResult};
use crate::{
    agent_jobs::MssqlAgentJobsMetadata,
    reads::AnyScope,
    resources::readable_history::{MssqlReadableResourceLimitation, MssqlResourceReplicaRole},
};
use culprit_model::coverage::StateSourceCoverage;
use culprit_model::{NativeIdentity, Result, wait_resources::ObservedWaitResource};
use culprit_mssql_portable::reports::focus::{
    CompilationAdmissionMembership, FocusSourceState, RequestMemoryMembership,
};
use culprit_mssql_portable::reports::{
    backup::MssqlBackupHistoryScope, full_text::MssqlFullTextPopulationMetadata,
    managed_instance::MssqlManagedInstanceResourceLayout,
};
use culprit_protocol::SampleHistoryDescription;
use culprit_protocol::StateSnapshotDescription;
use culprit_protocol::{
    DiagnosticEvidenceRef,
    activity::{ActivityLock, RequestPoint, RequestSession},
};
use serde::Serialize;
use std::collections::BTreeMap;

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
    BlockingStatementsContext {
        snapshot: &'a StateSnapshotDescription<D>,
        focus_key: String,
    },
    FocusedRequestMemoryContext {
        snapshot: &'a StateSnapshotDescription<D>,
        focus_key: String,
        source: FocusSourceState,
        membership: RequestMemoryMembership,
    },
    PageWaitWritersContext {
        snapshot: &'a StateSnapshotDescription<D>,
        focus_key: String,
        database_writable: Option<bool>,
    },
    PageTaskHoldersContext {
        snapshot: &'a StateSnapshotDescription<D>,
        focus_key: String,
        database_writable: Option<bool>,
    },
    FocusedCompilationAdmissionContext {
        snapshot: &'a StateSnapshotDescription<D>,
        focus_key: String,
        source: FocusSourceState,
        membership: CompilationAdmissionMembership,
    },
    FocusedPageWaitContext {
        snapshot: &'a StateSnapshotDescription<D>,
        result: Box<PublishedPageWait<'a>>,
    },
    #[serde(untagged)]
    LocalPoint(LocalPoint<'a, D>),
    /// The capture of a selected read, under the name of its dataset.
    #[serde(untagged)]
    About {
        kind: String,
        data: PublishedScope<'a, D>,
    },
}

#[derive(Serialize)]
pub(crate) struct PublishedScope<'a, D> {
    snapshot: &'a StateSnapshotDescription<D>,
    target_key: String,
    #[serde(flatten)]
    seen: BTreeMap<&'static str, serde_json::Value>,
    database_writable: bool,
}

impl<'a, D> PublishedSnapshot<'a, D> {
    pub(crate) fn about(snapshot: &'a StateSnapshotDescription<D>, scope: &dyn AnyScope<'a>) -> Result<Self> {
        let dataset = serde_json::to_value(scope.dataset()).map_err(|_| crate::row::invalid_data())?;
        let dataset = dataset.as_str().ok_or_else(crate::row::invalid_data)?;
        Ok(Self::About {
            kind: format!("{dataset}-context"),
            data: PublishedScope {
                snapshot,
                target_key: scope.target_key()?,
                seen: BTreeMap::from([scope.seen()?]),
                database_writable: scope.database_writable(),
            },
        })
    }
}

#[derive(Serialize)]
pub(crate) struct PublishedPageWait<'a> {
    focus: PageParticipant<'a>,
    observed_from: &'a str,
    observed_until: &'a str,
    source: FocusSourceState,
    request: PageWaitRequestState,
    wait: PageWaitRelation,
}

#[derive(Serialize)]
struct PageParticipant<'a> {
    key: String,
    parent: &'a DiagnosticEvidenceRef,
    source: &'a str,
    epoch: &'a str,
    original_observed_at: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    statement_identity: Option<&'a NativeIdentity>,
    resource: &'a ObservedWaitResource,
}

impl<'a> PublishedPageWait<'a> {
    pub(crate) fn from_result<N: RequestSession, L: ActivityLock>(
        result: &'a ActivityWaitFocusResult<RequestPoint<N, L>>,
    ) -> culprit_model::Result<Self>
    where
        RequestPoint<N, L>: Serialize,
    {
        let participant = result.focus.participant();
        Ok(Self {
            focus: PageParticipant {
                key: result.focus.key()?,
                parent: &participant.parent,
                source: &participant.source,
                epoch: &participant.epoch,
                original_observed_at: &participant.original_observed_at,
                statement_identity: participant.statement_identity.as_ref(),
                resource: &result.focus.resource,
            },
            observed_from: &result.observed_from,
            observed_until: &result.observed_until,
            source: result.source,
            request: result.request,
            wait: result.wait,
        })
    }
}

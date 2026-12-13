use super::{
    CompilationAdmissionMembership, DeliveryProblem, FocusSourceState, LocalPointContext, RequestMemoryMembership,
    Result, Serialize, SourceObservation, StateSnapshotDescription, Value, serialize,
};
use crate::facts::MssqlFact;
use culprit_model::locate_error;
use culprit_model::wait_resources::ObservedWaitResource;
use culprit_model::{coverage::StateSourceCoverage, identity::NativeIdentity};
use culprit_mssql::columnstore_rowgroups::ColumnstoreSelection;
use culprit_mssql::operations::full_text_populations::FullTextSelection;
use culprit_mssql::{
    agent_jobs::MssqlAgentJobsMetadata,
    request_work::page_waits::{PageWaitRelation, PageWaitRequestState},
    resources::readable_history::{MssqlReadableResourceLimitation, MssqlResourceReplicaRole},
};
use culprit_mssql_portable::reports::backup::MssqlBackupHistoryScope;
use culprit_mssql_portable::reports::managed_instance::MssqlManagedInstanceResourceLayout;
use culprit_mssql_portable::reports::{
    full_text::MssqlFullTextPopulationMetadata, table_memory::MssqlTableMemoryMetadata,
};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, SampleHistoryDescription, SampleHistoryHeader};

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublicObservation<'a> {
    FocusedRequestMemoryContext {
        snapshot: &'a StateSnapshotDescription,
        focus_key: String,
        source: FocusSourceState,
        membership: RequestMemoryMembership,
    },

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
    PageWaitTargetsContext {
        snapshot: &'a StateSnapshotDescription,
        database_writable: Option<bool>,
        original_activity_key: Option<String>,
    },
    DatabasePerformanceCountersContext(LocalPointContext<'a>),
    SuspectPagesContext(LocalPointContext<'a>),
    BackupHistory {
        snapshot: &'a StateSnapshotDescription,
        scope: &'a MssqlBackupHistoryScope,
        database_writable: bool,
    },
    MssqlAgentJobs {
        snapshot: &'a StateSnapshotDescription,
        metadata: &'a MssqlAgentJobsMetadata,
    },
    MssqlPoolCurrentContext {
        snapshot: &'a StateSnapshotDescription,
    },
    MssqlPoolSettingsContext {
        snapshot: &'a StateSnapshotDescription,
    },
    MssqlReplicationContext {
        snapshot: &'a StateSnapshotDescription,
        database_writable: bool,
    },
    TableMemoryContext {
        snapshot: &'a StateSnapshotDescription,
        target_key: String,
        metadata: &'a MssqlTableMemoryMetadata,
        database_writable: bool,
    },
    ColumnstoreRowgroupsContext {
        snapshot: &'a StateSnapshotDescription,
        target_key: String,
        index_type: u8,
        database_writable: bool,
    },
    FullTextPopulationsContext {
        snapshot: &'a StateSnapshotDescription,
        metadata: &'a MssqlFullTextPopulationMetadata,
        target_key: String,
        database_writable: bool,
    },
    CacheEntryMemoryContext {
        snapshot: &'a StateSnapshotDescription,
        focus_key: String,
    },
    PageWaitWritersContext {
        snapshot: &'a StateSnapshotDescription,
        focus_key: String,
        database_writable: Option<bool>,
    },
    PageTaskHoldersContext {
        snapshot: &'a StateSnapshotDescription,
        focus_key: String,
        database_writable: Option<bool>,
    },
    FocusedCompilationAdmissionContext {
        snapshot: &'a StateSnapshotDescription,
        focus_key: String,
        source: FocusSourceState,
        membership: CompilationAdmissionMembership,
    },
    FocusedPageWaitContext {
        snapshot: &'a StateSnapshotDescription,
        result: Box<FocusResult<'a>>,
    },
}

#[derive(Serialize)]
struct FocusResult<'a> {
    focus: Focus<'a>,
    observed_from: &'a str,
    observed_until: &'a str,
    source: FocusSourceState,
    request: PageWaitRequestState,
    wait: PageWaitRelation,
}
#[derive(Serialize)]
struct Focus<'a> {
    key: String,
    parent: &'a DiagnosticEvidenceRef,
    source: &'a str,
    epoch: &'a str,
    original_observed_at: &'a str,
    statement_identity: &'a NativeIdentity,
    resource: &'a ObservedWaitResource,
}

pub(crate) trait MssqlPublicationContext {
    fn project_observation(&self, value: &SourceObservation) -> Result<Value>;
}

impl MssqlPublicationContext for MssqlFact {
    fn project_observation(&self, value: &SourceObservation) -> Result<Value> {
        let projected = match (value, self) {
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::FocusedRequestMemoryScope { result },
            ) => PublicObservation::FocusedRequestMemoryContext {
                snapshot,
                focus_key: result.focus.key()?,
                source: result.source,
                membership: result.membership,
            },

            (
                SourceObservation::SampleHistory { header: SampleHistoryHeader::Retained(retained), .. },
                MssqlFact::MssqlReadableResources(value),
            ) if retained == &value.history => PublicObservation::MssqlReadableResourcesContext {
                history: &value.history,
                observed_role: value.observed_role,
                limitations: value.limitations(),
            },
            (
                SourceObservation::SampleHistory {
                    header: SampleHistoryHeader::BoundedSource { from, until, observed_at, coverage },
                    ..
                },
                MssqlFact::MssqlManagedInstanceResourcesScope(history),
            ) if from == &history.from
                && until == &history.until
                && observed_at == &history.observed_at
                && coverage == &history.coverage =>
            {
                PublicObservation::MssqlManagedInstanceResources {
                    from: &history.from,
                    until: &history.until,
                    observed_at: &history.observed_at,
                    native_engine_edition: history.native_engine_edition,
                    coverage: &history.coverage,
                    native_rows: history.native_rows,
                    layout: &history.layout,
                }
            }
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::PageWaitTargetsScope { database_writable, original_activity },
            ) => PublicObservation::PageWaitTargetsContext {
                snapshot,
                database_writable: *database_writable,
                original_activity_key: original_activity.as_ref().map(DiagnosticCaptureRef::key).transpose()?,
            },
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::DatabasePerformanceCountersScope { database_writable, .. },
            ) => PublicObservation::DatabasePerformanceCountersContext(LocalPointContext::new(
                snapshot,
                *database_writable,
            )),
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::SuspectPagesScope { database_writable, .. },
            ) => PublicObservation::SuspectPagesContext(LocalPointContext::new(snapshot, *database_writable)),
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::BackupHistoryScope { scope, database_writable },
            ) => PublicObservation::BackupHistory { snapshot, scope, database_writable: *database_writable },
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::MssqlAgentJobsScope { metadata },
            ) => PublicObservation::MssqlAgentJobs { snapshot, metadata },
            (SourceObservation::Snapshot { snapshot, header: None, .. }, MssqlFact::MssqlPoolCurrentScope { .. }) => {
                PublicObservation::MssqlPoolCurrentContext { snapshot }
            }
            (SourceObservation::Snapshot { snapshot, header: None, .. }, MssqlFact::MssqlPoolSettingsScope { .. }) => {
                PublicObservation::MssqlPoolSettingsContext { snapshot }
            }
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::MssqlReplicationScope { database_writable, .. },
            ) => PublicObservation::MssqlReplicationContext { snapshot, database_writable: *database_writable },
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::TableMemoryScope { target, metadata, database_writable },
            ) => PublicObservation::TableMemoryContext {
                snapshot,
                target_key: target.key()?,
                metadata,
                database_writable: *database_writable,
            },
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::ColumnstoreRowgroupsScope { target, index_type, database_writable },
            ) => PublicObservation::ColumnstoreRowgroupsContext {
                snapshot,
                target_key: target.key()?,
                index_type: *index_type,
                database_writable: *database_writable,
            },
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::FullTextPopulationsScope { target, metadata, database_writable },
            ) => PublicObservation::FullTextPopulationsContext {
                snapshot,
                metadata,
                target_key: target.key()?,
                database_writable: *database_writable,
            },
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::CacheEntryMemoryScope { focus },
            ) => PublicObservation::CacheEntryMemoryContext { snapshot, focus_key: focus.key()? },
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::PageWaitWritersScope { focus, database_writable },
            ) => PublicObservation::PageWaitWritersContext {
                snapshot,
                focus_key: focus.key()?,
                database_writable: *database_writable,
            },
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::PageTaskHoldersScope { focus, database_writable },
            ) => PublicObservation::PageTaskHoldersContext {
                snapshot,
                focus_key: focus.key()?,
                database_writable: *database_writable,
            },
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::FocusedCompilationAdmissionScope { result },
            ) => PublicObservation::FocusedCompilationAdmissionContext {
                snapshot,
                focus_key: result.focus.key()?,
                source: result.source,
                membership: result.membership,
            },
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                MssqlFact::FocusedPageWaitScope { result },
            ) => PublicObservation::FocusedPageWaitContext {
                snapshot,
                result: Box::new(FocusResult {
                    focus: Focus {
                        key: result.focus.key()?,
                        parent: &result.focus.participant().parent,
                        source: &result.focus.participant().source,
                        epoch: &result.focus.participant().epoch,
                        original_observed_at: &result.focus.participant().original_observed_at,
                        statement_identity: &result.focus.participant().statement_identity,
                        resource: &result.focus.resource,
                    },
                    observed_from: &result.observed_from,
                    observed_until: &result.observed_until,
                    source: result.source,
                    request: result.request,
                    wait: result.wait,
                }),
            },
            _ => {
                return Err(locate_error!(
                    DeliveryProblem::Integrity.error(),
                    "evidence.publication_context.mssql_fact"
                ));
            }
        };
        serialize(projected)
    }
}

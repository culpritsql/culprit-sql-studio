//! Warehouse coverage exposes only public fields and opaque links to private original evidence.
use super::SourceObservation;
use crate::{
    ActivityCaptureHeader, ActivitySnapshotDescription, DatasetFields, DiagnosticCaptureDescription,
    DiagnosticCaptureRef, EventHistoryDescription, QueryHistoryDescription, SampleHistoryDescription,
    SampleHistoryHeader, SnapshotCaptureHeader, SourceReadHeader, StateSnapshotDescription,
    activity::{ActivityBlockingFocusResult, ActivityLock, RequestPoint, RequestSession},
    derived_diagnosis::DerivedDiagnosisDescription,
    request_work::FocusedRequestResult,
};
use culprit_model::{
    CaptureIdentity, Result, StateSourceCoverage,
    coverage::UnreadFiles,
    error_detail::DeliveryProblem,
    identity::{FocusedRequestBinding, FocusedRequestMembership},
    locate_error,
    plan::digest,
    valid_digest,
};
use serde::{Deserialize as _, Serialize};
use serde_json::Value;

/// A read whose scope only its engine can publish.
pub enum ScopedRead<'a, D, Blocking> {
    Snapshot(&'a StateSnapshotDescription<D>),
    History(&'a SampleHistoryHeader),
    Blocking { snapshot: &'a ActivitySnapshotDescription, result: &'a Blocking },
    Activity { snapshot: &'a ActivitySnapshotDescription, keys: PublishedReadKeys<'a> },
}

/// What the readers of a publication learn about the scope of a read. Names of servers and of objects stay private.
pub trait PublishedScope<D, Blocking> {
    /// `None` if this fact isn't the scope of such a read. Then nothing of the capture is published.
    fn published_scope(&self, read: ScopedRead<'_, D, Blocking>) -> Result<Option<Value>>;
}

pub fn published(public: impl Serialize) -> Result<Value> {
    serde_json::to_value(public)
        .map_err(|_| locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.serialize"))
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublicObservation<'a, D, Settings, Blocking> {
    CollectorConnectionContext {
        attempt: &'a CaptureIdentity,
        snapshot_sha256: &'a str,
        collector_started_at: &'a str,
        collector_finished_at: &'a str,
    },
    QueryHistory(&'a QueryHistoryDescription),
    FileFeed {
        snapshot: &'a StateSnapshotDescription<D>,
        bytes: u64,
        sealed: bool,
    },
    RetainedSamples(&'a SampleHistoryDescription),
    RetainedEvents(&'a EventHistoryDescription),
    Activity(&'a ActivitySnapshotDescription),
    Snapshot(&'a StateSnapshotDescription<D>),
    SnapshotAcquisitionContext {
        snapshot: &'a StateSnapshotDescription<D>,
        settings_context: Option<&'a Settings>,
        acquisition_key: String,
        /// `None` if the server has no role, because every node of its cluster writes.
        database_writable: Option<bool>,
    },
    LocalResourceContext {
        snapshot: &'a StateSnapshotDescription<D>,
        database_writable: bool,
    },
    MaintenanceProgressContext(FocusedRequestContext<'a, D>),
    CurrentRequestWorkContext(FocusedRequestContext<'a, D>),
    DiagnosticContext(Value),
    DerivedDiagnosis(&'a DerivedDiagnosisDescription),
    #[serde(untagged)]
    FocusedBlocking(Blocking),
}

/// What the publication of a read of a server's log tells about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedLogRead {
    pub failures: u32,
    /// The entries that neither it nor a later one brings.
    pub missing: Option<UnreadFiles>,
}

impl PublishedLogRead {
    /// `None` for the publication of anything else.
    pub fn of_publication(source_description: &Value) -> Option<Self> {
        let observation = source_description.get("observation")?;
        if observation.get("kind")?.as_str()? != "file-feed" {
            return None;
        }
        let snapshot = observation.pointer("/data/snapshot")?;
        let failures = u32::try_from(snapshot.get("records")?.as_u64()?).ok()?;
        let sources = Vec::<StateSourceCoverage>::deserialize(snapshot.get("sources")?).ok()?;
        Some(Self::of_sources(failures, &sources))
    }

    pub fn of_sources(failures: u32, sources: &[StateSourceCoverage]) -> Self {
        let missing = |source: &StateSourceCoverage| source.unread_files()?.missing_for_good();
        Self { failures, missing: sources.iter().filter_map(missing).reduce(UnreadFiles::and) }
    }
}

#[derive(Serialize)]
struct FocusedRequestContext<'a, D> {
    snapshot: &'a StateSnapshotDescription<D>,
    focus_key: Option<String>,
    database_writable: Option<bool>,
    binding: FocusedRequestBinding,
    membership: FocusedRequestMembership,
}
impl<'a, D> FocusedRequestContext<'a, D> {
    fn new<N: RequestSession, L: ActivityLock>(
        snapshot: &'a StateSnapshotDescription<D>,
        result: &FocusedRequestResult<RequestPoint<N, L>>,
    ) -> Result<Self>
    where
        RequestPoint<N, L>: Serialize,
    {
        Ok(Self {
            snapshot,
            focus_key: result.focus.as_ref().map(|focus| focus.key()).transpose()?,
            database_writable: result.database_writable,
            binding: result.binding,
            membership: result.membership,
        })
    }
}

#[derive(Serialize)]
struct DiagnosticContext<'a> {
    controller_version: u32,
    parent: &'a DiagnosticCaptureRef,
    step_id: &'a str,
    analyzed_at: &'a str,
    records: u32,
    checkpoint_records: u32,
    scope_keys: Vec<&'a str>,
}

impl<Scope> DiagnosticCaptureDescription<Scope> {
    /// The original scope bindings, including prior native identities, remain in the authenticated capture.
    pub fn published_context(&self) -> Result<Value> {
        serde_json::to_value(DiagnosticContext {
            controller_version: self.controller_version,
            parent: &self.parent,
            step_id: &self.step_id,
            analyzed_at: self.analyzed_at.as_str(),
            records: self.records,
            checkpoint_records: self.checkpoint_records,
            scope_keys: self.scope_bindings.keys().map(String::as_str).collect(),
        })
        .map_err(|_| {
            locate_error!(DeliveryProblem::Integrity.error(), "evidence.diagnostic_projection.context_serialize")
        })
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublicRead<'a, D> {
    SourceReadContext {
        snapshot: &'a StateSnapshotDescription<D>,
        #[serde(flatten)]
        keys: PublishedReadKeys<'a>,
    },
}

/// Only opaque digests can enter the public focus and execution columns, including native activity projections.
#[derive(Serialize)]
pub struct PublishedReadKeys<'a> {
    focus_key: &'a str,
    execution_key: String,
}

impl SourceReadHeader {
    /// The engine authenticates the execution scope before supplying its public identifier.
    pub fn published_keys(&self, execution_key: String) -> Result<PublishedReadKeys<'_>> {
        if !valid_digest(&self.focus_key) || !valid_digest(&execution_key) {
            return Err(locate_error!(
                DeliveryProblem::Integrity.error(),
                "evidence.publication_context.source_read_keys"
            ));
        }
        Ok(PublishedReadKeys { focus_key: &self.focus_key, execution_key })
    }

    pub fn published_snapshot<D: Serialize>(
        &self,
        snapshot: &StateSnapshotDescription<D>,
        execution_key: String,
    ) -> Result<Value> {
        serde_json::to_value(PublicRead::SourceReadContext { snapshot, keys: self.published_keys(execution_key)? })
            .map_err(|_| {
                locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.source_read_serialize")
            })
    }
}

impl<D, Settings: Serialize, N: RequestSession, L: ActivityLock, Scope, Fact>
    SourceObservation<
        DatasetFields<D>,
        Settings,
        FocusedRequestResult<RequestPoint<N, L>>,
        ActivityBlockingFocusResult<RequestPoint<N, L>>,
        Scope,
        Fact,
    >
where
    DatasetFields<D>: Serialize,
    RequestPoint<N, L>: Serialize,
{
    /// Project unscoped observations. A native scope must go through its engine's narrower publication policy.
    pub fn published_context(&self) -> Result<impl Serialize + '_> {
        let projected: PublicObservation<'_, DatasetFields<D>, Settings, _> = match self {
            Self::CollectorConnection(value) => PublicObservation::CollectorConnectionContext {
                attempt: &value.attempt,
                snapshot_sha256: &value.snapshot_sha256,
                collector_started_at: &value.observed_from,
                collector_finished_at: &value.observed_until,
            },
            Self::QueryHistory(value) => PublicObservation::QueryHistory(value),
            Self::SampleHistory { header: SampleHistoryHeader::Retained(value), scope: None } => {
                PublicObservation::RetainedSamples(value)
            }
            Self::EventHistory { history, scope: None } => PublicObservation::RetainedEvents(history),
            Self::Activity { snapshot, header: None, scope: None } => PublicObservation::Activity(snapshot),
            Self::Activity {
                snapshot,
                header: Some(ActivityCaptureHeader::FocusedBlocking { result }),
                scope: None,
            } => PublicObservation::FocusedBlocking(result.published_context(snapshot)?),
            Self::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::FileFeed(range)), scope: None } => {
                PublicObservation::FileFeed {
                    snapshot,
                    bytes: range.bytes_read().ok_or_else(|| {
                        locate_error!(
                            DeliveryProblem::Integrity.error(),
                            "evidence.publication_context.file_feed_bytes"
                        )
                    })?,
                    sealed: range.end.sealed,
                }
            }
            Self::Snapshot { snapshot, header: None, scope: None } => PublicObservation::Snapshot(snapshot),
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::Acquisition { execution, settings_context }),
                scope: None,
            } => PublicObservation::SnapshotAcquisitionContext {
                snapshot,
                settings_context: settings_context.as_ref(),
                acquisition_key: digest(&serde_json::to_vec(execution).map_err(|_| {
                    locate_error!(
                        DeliveryProblem::Integrity.error(),
                        "evidence.publication_context.acquisition_serialize"
                    )
                })?),
                database_writable: execution.database_writable,
            },
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::LocalResource { database_writable, .. }),
                scope: None,
            } => PublicObservation::LocalResourceContext { snapshot, database_writable: *database_writable },
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::FocusedRequest { result }),
                scope: None,
            } => {
                let context = FocusedRequestContext::new(snapshot, result)?;
                match snapshot.dataset {
                    DatasetFields::MaintenanceProgress => PublicObservation::MaintenanceProgressContext(context),
                    DatasetFields::CurrentRequestWork => PublicObservation::CurrentRequestWorkContext(context),
                    _ => {
                        return Err(locate_error!(
                            DeliveryProblem::Integrity.error(),
                            "evidence.publication_context.request_dataset"
                        ));
                    }
                }
            }
            Self::DerivedDiagnosis(value) => PublicObservation::DerivedDiagnosis(value),
            Self::Diagnostics(value) => PublicObservation::DiagnosticContext(value.published_context()?),
            Self::PagedSnapshot { .. }
            | Self::Snapshot { .. }
            | Self::Activity { .. }
            | Self::SampleHistory { .. }
            | Self::EventHistory { .. } => {
                return Err(locate_error!(
                    DeliveryProblem::Integrity.error(),
                    "evidence.publication_context.observation"
                ));
            }
        };
        Ok(projected)
    }
}

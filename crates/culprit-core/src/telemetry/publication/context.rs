//! Public coverage is an explicit projection, not a partially serialized private native source description.

use crate::telemetry::*;
use culprit_model::CaptureIdentity;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_protocol::{
    ActivitySnapshotDescription, EventHistoryDescription, QueryHistoryDescription, SampleHistoryDescription,
    SampleHistoryHeader, activity::BlockingClosureDescription,
};
use serde::Serialize;
use serde_json::Value;

mod mssql;
pub(crate) use mssql::MssqlPublicationContext;
mod mysql;
pub(crate) use mysql::project_mysql_observation;
mod postgres;
pub(crate) use postgres::project_observation as project_postgres_observation;

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublicObservation<'a> {
    CollectorConnectionContext {
        attempt: &'a CaptureIdentity,
        snapshot_sha256: &'a str,
        collector_started_at: &'a str,
        collector_finished_at: &'a str,
    },
    QueryHistory(&'a QueryHistoryDescription),
    FileFeed {
        snapshot: &'a StateSnapshotDescription,
        bytes: u64,
        sealed: bool,
    },
    RetainedSamples(&'a SampleHistoryDescription),
    RetainedEvents(&'a EventHistoryDescription),
    Activity(&'a ActivitySnapshotDescription),
    FocusedBlockingContext {
        snapshot: &'a ActivitySnapshotDescription,
        focus_key: String,
        binding: FocusedRequestBinding,
        membership: FocusedRequestMembership,
        request_end: BlockingRequestState,
        closure: &'a BlockingClosureDescription,
    },
    Snapshot(&'a StateSnapshotDescription),
    SnapshotAcquisitionContext {
        snapshot: &'a StateSnapshotDescription,
        settings_context: Option<&'a NativeSettingsContext>,
        acquisition_key: String,
        database_writable: bool,
    },
    LocalResourceContext(LocalPointContext<'a>),
    SourceReadContext {
        snapshot: &'a StateSnapshotDescription,
        focus_key: &'a str,
        execution_key: String,
    },
    MaintenanceProgressContext(FocusedRequestContext<'a>),
    CurrentRequestWorkContext {
        profile: CurrentRequestWorkProfile,
        #[serde(flatten)]
        context: FocusedRequestContext<'a>,
    },
    DiagnosticContext(Value),
    DerivedDiagnosis(&'a culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription),
}

#[derive(Serialize)]
struct FocusedRequestContext<'a> {
    snapshot: &'a StateSnapshotDescription,
    focus_key: Option<String>,
    database_writable: Option<bool>,
    binding: FocusedRequestBinding,
    membership: FocusedRequestMembership,
}
impl<'a> FocusedRequestContext<'a> {
    fn new(snapshot: &'a StateSnapshotDescription, result: &FocusedRequestResult) -> Result<Self> {
        Ok(Self {
            snapshot,
            focus_key: result.focus.as_ref().map(|focus| focus.key()).transpose()?,
            database_writable: result.database_writable,
            binding: result.binding,
            membership: result.membership,
        })
    }
}

/// Only public acquisition coverage/role. Original database/member/fork proof stays in the private manifest.
#[derive(Serialize)]
struct LocalPointContext<'a> {
    snapshot: &'a StateSnapshotDescription,
    database_writable: bool,
}
impl<'a> LocalPointContext<'a> {
    fn new(snapshot: &'a StateSnapshotDescription, database_writable: bool) -> Self {
        Self { snapshot, database_writable }
    }
}

pub fn observation(source: &CollectionDescription) -> Result<Value> {
    if let Some(context) =
        crate::retained_synthesis::collected_evidence::native_operations::selected_publication(source)
            .map_err(|error| DeliveryProblem::Integrity.error().with_diagnostic_from(&error))?
    {
        return serialize(context);
    }
    let value = &source.observation;
    if let SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::SourceRead(header)), .. } = value
    {
        let question = value
            .source_read_question()
            .filter(|question| question.accepts_dataset(snapshot.dataset))
            .ok_or_else(|| {
                locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.source_read_question")
            })?;
        let projected = PublicObservation::SourceReadContext {
            snapshot,
            focus_key: &header.focus_key,
            execution_key: SourceReadExecutionScope::from_context(question, &header.execution)?.key()?,
        };
        return serde_json::to_value(projected).map_err(|_| {
            locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.source_read_serialize")
        });
    }
    if let Some(scope) = value.engine_scope() {
        return scope.project_observation(value);
    }
    let projected = match value {
        SourceObservation::CollectorConnection(value) => PublicObservation::CollectorConnectionContext {
            attempt: &value.attempt,
            snapshot_sha256: &value.snapshot_sha256,
            collector_started_at: &value.observed_from,
            collector_finished_at: &value.observed_until,
        },
        SourceObservation::QueryHistory(value) => PublicObservation::QueryHistory(value),
        SourceObservation::SampleHistory { header: SampleHistoryHeader::Retained(value), scope: None } => {
            PublicObservation::RetainedSamples(value)
        }
        SourceObservation::EventHistory { history, scope: None } => PublicObservation::RetainedEvents(history),
        SourceObservation::Activity { snapshot, header: None, scope: None } => PublicObservation::Activity(snapshot),
        SourceObservation::Activity {
            snapshot,
            header: Some(ActivityCaptureHeader::FocusedBlocking { result }),
            scope: None,
        } => return focused_blocking(snapshot, result),
        SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::FileFeed(range)), scope: None } => {
            PublicObservation::FileFeed {
                snapshot,
                bytes: range.bytes_read().ok_or_else(|| {
                    locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.file_feed_bytes")
                })?,
                sealed: range.end.sealed,
            }
        }
        SourceObservation::Snapshot { snapshot, header: None, scope: None } => PublicObservation::Snapshot(snapshot),
        SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::Acquisition { execution, settings_context }),
            scope: None,
        } => PublicObservation::SnapshotAcquisitionContext {
            snapshot,
            settings_context: settings_context.as_ref(),
            acquisition_key: digest(&serde_json::to_vec(execution).map_err(|_| {
                locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.acquisition_serialize")
            })?),
            database_writable: execution.database_writable.ok_or_else(|| {
                locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.database_writable")
            })?,
        },
        SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::LocalResource { database_writable }),
            scope: None,
        } => PublicObservation::LocalResourceContext(LocalPointContext::new(snapshot, *database_writable)),
        SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: None, result })),
            scope: None,
        } => PublicObservation::MaintenanceProgressContext(FocusedRequestContext::new(snapshot, result)?),
        SourceObservation::Snapshot {
            snapshot,
            header:
                Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: Some(profile), result })),
            scope: None,
        } => PublicObservation::CurrentRequestWorkContext {
            profile: *profile,
            context: FocusedRequestContext::new(snapshot, result)?,
        },
        SourceObservation::DerivedDiagnosis(value) => PublicObservation::DerivedDiagnosis(value),
        SourceObservation::Diagnostics(value) => {
            PublicObservation::DiagnosticContext(super::investigations::diagnostic_context(value)?)
        }
        SourceObservation::PagedSnapshot { .. }
        | SourceObservation::Snapshot { .. }
        | SourceObservation::Activity { .. }
        | SourceObservation::SampleHistory { .. }
        | SourceObservation::EventHistory { .. } => {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.observation"));
        }
    };
    serialize(projected)
}

fn focused_blocking(snapshot: &ActivitySnapshotDescription, result: &ActivityBlockingFocusResult) -> Result<Value> {
    serialize(PublicObservation::FocusedBlockingContext {
        snapshot,
        focus_key: result.focus.key()?,
        binding: result.binding,
        membership: result.membership,
        request_end: result.request_end,
        closure: &result.closure,
    })
}

pub(crate) fn serialize(projected: impl Serialize) -> Result<Value> {
    serde_json::to_value(projected)
        .map_err(|_| locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.serialize"))
}

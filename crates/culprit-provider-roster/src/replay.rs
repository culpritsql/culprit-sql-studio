//! A test sends its read through the collector's own capture. An engine can find its answer in order while a shared rule
//! refuses it, and then the collector has nothing.
use async_trait::async_trait;
use culprit_check_kit::declared_incident::KnownCase;
use culprit_core::telemetry::{BuiltinCaptureFiles, CollectionRequest, TelemetrySource};
use culprit_model::{Result, Roster};
use culprit_native_collector::collector::{
    analytical::test_support::native_capture::{Captured, OwnedCaptures},
    capture::{CaptureAdmission, SourceFactory},
};
use culprit_protocol::{
    ActivityWaitOwner, CollectionStatus, DiagnosticEvidenceRef,
    derived_diagnosis::{participants::DerivedActor, responsibility::Named},
};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

struct Opens<F>(F);

#[async_trait]
impl<F> SourceFactory<BuiltinCaptureFiles> for Opens<F>
where
    F: Fn(&CollectionRequest) -> Result<Box<TelemetrySource>> + Send + Sync,
{
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
        Arc::<Roster>::new(culprit_portable_roster::builtin_roster())
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        (self.0)(request)
    }
}

/// What the collector keeps of a complete read, or why it keeps nothing.
pub(crate) async fn captured(
    captures: &mut OwnedCaptures,
    label: &str,
    request: CollectionRequest,
    open: impl Fn(&CollectionRequest) -> Result<Box<TelemetrySource>> + Clone + Send + Sync,
) -> Result<Box<Captured>> {
    let nobody_stops_it = CancellationToken::new();
    let read = captures.capture(label, request, &nobody_stops_it, |_| Opens(open.clone()));
    let captured = Box::new(Box::pin(read).await?);
    assert_eq!(captured.manifest.status, CollectionStatus::Complete, "{label}");
    let source = captured.source()?;
    assert!(source.partition_is_consistent() && source.observation.covers_request(), "{label}: {source:?}");
    Ok(captured)
}

/// Whom a case names as responsible, as a report does it with the row that opened the case.
pub(crate) fn named_by(case: &impl KnownCase, opening: &DiagnosticEvidenceRef) -> Vec<String> {
    let name = |one| match one {
        Named::Part(part) => {
            let part = part.shown_in(opening.clone()).unwrap();
            format!("{:?} {}", part.kind(), part.name())
        }
        Named::Statement(part) => format!("{part:?}"),
        Named::Session(named) => match named.session.actor {
            DerivedActor::Activity(key) | DerivedActor::Shared { key, .. } => {
                format!("{:?} {}", named.role, key.session.id)
            }
            DerivedActor::WaitOwner(ActivityWaitOwner::Session { id, .. }) => format!("{:?} {id}", named.role),
            DerivedActor::WaitOwner(owner) => format!("{:?} {owner:?}", named.role),
        },
    };
    case.names().into_iter().map(name).collect()
}

//! A test sends its read through the collector's own capture. An engine can find its answer in order while a shared rule
//! refuses it, and then the collector has nothing.
use async_trait::async_trait;
use culprit_core::telemetry::{
    BuiltinCaptureFiles, CollectionRequest, TelemetrySource, diagnostic_original_source_kind,
};
use culprit_model::{Result, Roster};
use culprit_native_collector::collector::{
    analytical::test_support::native_capture::{Captured, OwnedCaptures},
    capture::{CaptureAdmission, SourceFactory},
};
use culprit_protocol::{
    CollectionStatus,
    recipes::{Opener, Questions},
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

/// Whether the diagnosis looks for incidents in this answer. An engine can expect another header there than the one that
/// its read has, and then the collector keeps every answer and nothing ever opens. `None` for a read that shows none first.
pub(crate) fn is_searched_for_incidents(
    questions: &Questions,
    read: &str,
    captured: &Captured,
) -> Result<Option<bool>> {
    if !questions.opened_by.iter().any(|(opener, _)| matches!(opener, Opener::Read(id, _) if *id == read)) {
        return Ok(None);
    }
    Ok(Some(diagnostic_original_source_kind(captured.source()?).is_some()))
}

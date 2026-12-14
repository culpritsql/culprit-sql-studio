//! An approved profile is checked inside an existing held reader; this guard owns no native work.

use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_protocol::{SourceShutdown, TelemetryStream};
use culprit_read::NativeProfileGuard;

/// Use the same guard as the held native reader. Ordinary reads have no profile.
pub fn bind_profiled_source<S: CaptureSource<BuiltinCaptureFiles> + 'static>(
    inner: S,
    guard: Option<NativeProfileGuard>,
) -> Box<TelemetrySource> {
    match guard {
        Some(guard) => Box::new(GuardedTelemetrySource { inner, guard }),
        None => Box::new(inner),
    }
}

struct GuardedTelemetrySource<S> {
    inner: S,
    guard: NativeProfileGuard,
}

#[async_trait::async_trait]
impl<S: CaptureSource<BuiltinCaptureFiles>> CaptureSource<BuiltinCaptureFiles> for GuardedTelemetrySource<S> {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.guard.ensure_active()?;
        let description = self.inner.describe().await?;
        let context = SourceObservation::investigation_read_context(&description)?;
        self.guard.bind_native(&context, self.guard.observed_generation())?;
        Ok(description)
    }

    fn query_count(&self) -> u32 {
        self.inner.query_count()
    }

    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.inner.read_metrics()
    }

    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        self.guard.checked_binding()?;
        self.inner.read_page(stream, cursor).await
    }

    async fn finish(&mut self) -> Result<SourceCompletion> {
        let initial = self.guard.checked_binding()?;
        let completion = self.inner.finish().await?;
        if completion != SourceCompletion::Changed {
            let final_context = match &completion {
                SourceCompletion::Snapshot {
                    header:
                        Some(
                            SnapshotCompletionHeader::SourceRead { execution }
                            | SnapshotCompletionHeader::LocalResource { execution }
                            | SnapshotCompletionHeader::Acquisition { execution, .. },
                        ),
                    ..
                } => execution.as_ref(),
                _ => initial,
            };
            self.guard.verify_final(final_context, self.guard.observed_generation())?;
        }
        Ok(completion)
    }

    async fn close(&mut self) -> SourceShutdown {
        self.inner.close().await
    }
}

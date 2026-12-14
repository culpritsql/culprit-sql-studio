//! An approved profile is checked inside an existing held reader; this guard owns no native work.

use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{NativeReadContext, SourceShutdown, TelemetryStream};
use culprit_read::NativeProfileGuard;

pub struct GuardedTelemetrySource<S> {
    inner: S,
    guard: NativeProfileGuard,
    initial: Option<NativeReadContext>,
}

impl<S: TelemetrySource> GuardedTelemetrySource<S> {
    pub fn new(inner: S, guard: NativeProfileGuard) -> Self {
        Self { inner, guard, initial: None }
    }
}

#[async_trait::async_trait]
impl<S: TelemetrySource> TelemetrySource for GuardedTelemetrySource<S> {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.guard.ensure_active()?;
        let description = self.inner.describe().await?;
        let context = SourceObservation::investigation_read_context(&description)?;
        self.guard.bind_native(&context, self.guard.observed_generation())?;
        self.initial = Some(context);
        Ok(description)
    }

    fn query_count(&self) -> u32 {
        self.inner.query_count()
    }

    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.inner.read_metrics()
    }

    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        self.guard.check_connection(self.guard.observed_generation())?;
        self.inner.read_page(stream, cursor).await
    }

    async fn finish(&mut self) -> Result<SourceCompletion> {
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
                _ => self.initial.as_ref().ok_or_else(changed)?,
            };
            self.guard.verify_final(final_context, self.guard.observed_generation())?;
        }
        Ok(completion)
    }

    async fn close(&mut self) -> SourceShutdown {
        self.inner.close().await
    }
}
fn changed() -> culprit_model::error::Error {
    CollectionStop::SourceChanged.error()
}

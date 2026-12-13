//! An approved profile is checked inside an existing held reader; this guard owns no native work.

use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{NativeReadContext, SourceShutdown, TelemetryStream};
use culprit_read::{NativeProfileApproval, NativeProfileGuard};
use std::sync::Arc;

impl NativeProfileApproval for SourceProfileAdmission {
    fn approval_is_active(&self) -> bool {
        SourceProfileAdmission::approval_is_active(self)
    }
    fn matches_native_context(&self, context: &NativeReadContext) -> bool {
        SourceProfileAdmission::matches_native_context(self, context)
    }
}

#[derive(Clone)]
pub struct SourceProfileGuard {
    admission: Arc<SourceProfileAdmission>,
    native: NativeProfileGuard,
}

impl SourceProfileGuard {
    pub fn new(request: &CollectionRequest, admission: &SourceProfileAdmission) -> Result<Self> {
        if !admission.matches_request(request) {
            return Err(changed());
        }
        let admission = Arc::new(admission.clone());
        let native = NativeProfileGuard::new(admission.clone());
        Ok(Self { admission, native })
    }

    pub fn builtin_policy(&self) -> Option<&BuiltinRecipeSafety> {
        self.admission.builtin_policy()
    }

    /// Shares the original approval, native binding and refusal with the held driver session.
    pub fn native_guard(&self) -> NativeProfileGuard {
        self.native.clone()
    }

    pub fn observed_generation(&self) -> Option<u64> {
        self.native.observed_generation()
    }
    pub fn ensure_active(&self) -> Result<()> {
        self.native.ensure_active()
    }
    pub fn bind_native(&self, context: &NativeReadContext, generation: Option<u64>) -> Result<()> {
        self.native.bind_native(context, generation)
    }
    pub fn check_connection(&self, generation: Option<u64>) -> Result<()> {
        self.native.check_connection(generation)
    }
    pub fn verify_final(&self, context: &NativeReadContext, generation: Option<u64>) -> Result<()> {
        self.native.verify_final(context, generation)
    }
}

pub struct GuardedTelemetrySource<S> {
    inner: S,
    guard: SourceProfileGuard,
    initial: Option<NativeReadContext>,
}

impl<S: TelemetrySource> GuardedTelemetrySource<S> {
    pub fn new(inner: S, guard: SourceProfileGuard) -> Self {
        Self { inner, guard, initial: None }
    }
}

#[async_trait::async_trait]
impl<S: TelemetrySource> TelemetrySource for GuardedTelemetrySource<S> {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.guard.ensure_active()?;
        let description = self.inner.describe().await?;
        let context = description.investigation_read_context()?;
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

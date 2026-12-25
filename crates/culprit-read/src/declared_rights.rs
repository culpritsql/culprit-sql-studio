//! A read that the server refuses names the rights that its owner declared for it, wherever in the read it happened.
use culprit_model::error::{DatabaseFailure, DeclaredRight, FailureClass, SourceRefusal, StoppedRead};
use culprit_model::{Error, ErrorCode, Result};
use culprit_protocol::{CaptureSource, CollectionReadFields, SourceDomain, SourceShutdown, TelemetryStream};

#[cfg(test)]
mod tests;

/// Name what the login lacks, from the declaration of the read that the server refused. A reader that already said why
/// it was refused knows better, and what is no question of rights stays as it is.
pub fn name_missing_right(error: Error, rights: &[DeclaredRight]) -> Error {
    let class = error.diagnostic().and_then(|diagnostic| diagnostic.class);
    let refused = error.code == ErrorCode::PermissionDenied
        && error.detail.is_none()
        && error.diagnostic().is_none_or(|diagnostic| diagnostic.refusal.is_none())
        && matches!(class, None | Some(FailureClass::Database { kind: DatabaseFailure::Permission, .. }));
    if !refused || rights.is_empty() {
        return error;
    }
    let refusal = SourceRefusal::missing_right(rights);
    error.with_hint(refusal.message()).with_refusal(refusal)
}

struct DeclaredSource<D: SourceDomain> {
    inner: Box<dyn CaptureSource<D>>,
    rights: &'static [DeclaredRight],
}

pub fn with_declared_rights<D: SourceDomain>(
    inner: Box<dyn CaptureSource<D>>,
    rights: &'static [DeclaredRight],
) -> Box<dyn CaptureSource<D>> {
    Box::new(DeclaredSource { inner, rights })
}

impl<D: SourceDomain> DeclaredSource<D> {
    fn named<T>(&self, answer: Result<T>) -> Result<T> {
        answer.map_err(|error| name_missing_right(error, self.rights))
    }
}

#[async_trait::async_trait]
impl<D: SourceDomain> CaptureSource<D> for DeclaredSource<D> {
    async fn describe(&mut self) -> Result<D::Description> {
        let answer = self.inner.describe().await;
        self.named(answer)
    }

    async fn read_page(
        &mut self,
        stream: TelemetryStream,
        cursor: Option<&str>,
    ) -> Result<CollectionReadFields<D::Row, String>> {
        let answer = self.inner.read_page(stream, cursor).await;
        self.named(answer)
    }

    async fn finish(&mut self) -> Result<D::Completion> {
        let answer = self.inner.finish().await;
        self.named(answer)
    }

    async fn close(&mut self) -> SourceShutdown {
        self.inner.close().await
    }

    fn read_metrics(&self) -> Option<D::ReadMetrics> {
        self.inner.read_metrics()
    }

    fn stopped_read(&self) -> Option<StoppedRead> {
        self.inner.stopped_read()
    }

    fn query_count(&self) -> u32 {
        self.inner.query_count()
    }
}

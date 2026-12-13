//! Keep frame observation, authority rechecks, measurement and shutdown on the acquired native session.
use super::NativeRead;
use crate::SourceReadMetrics;
use culprit_model::Result;
use culprit_mssql_knowledge::session::FrozenDeclaration;
use culprit_protocol::SourceShutdown;
use culprit_read::NativeFrozenCapture;

pub(crate) struct FrozenReader<R, D> {
    io: R,
    declaration: D,
}

impl<R: NativeRead, D: FrozenDeclaration> FrozenReader<R, D> {
    #[cfg(feature = "native-test-support")]
    pub(crate) fn fixture_session_mut(&mut self) -> &mut R {
        &mut self.io
    }
    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) fn session(&self) -> &R {
        &self.io
    }

    pub(crate) fn bind(io: R, declaration: D) -> Self {
        Self { io, declaration }
    }
}

#[async_trait::async_trait]
impl<R: NativeRead, D: FrozenDeclaration> NativeFrozenCapture for FrozenReader<R, D> {
    type Frame = D::Frame;
    type Work = SourceReadMetrics;

    fn check_lifetime(&self) -> Result<()> {
        self.declaration.check_lifetime(&self.io)
    }
    async fn observe(&mut self) -> Result<Self::Frame> {
        self.declaration.observe(&mut self.io).await
    }
    async fn verify(&mut self) -> Result<bool> {
        self.declaration.verify(&mut self.io).await
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

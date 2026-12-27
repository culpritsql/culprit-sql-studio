//! Keep frame observation, authority rechecks, measurement and shutdown on the acquired native session.
use super::{NativeRead, steps::Stepped};
use crate::SourceReadMetrics;
use culprit_model::{
    Result,
    error::{ReadStep, StoppedRead},
};
use culprit_mssql_knowledge::session::{FrozenDeclaration, SqlServerSession};
use culprit_protocol::SourceShutdown;
use culprit_read::NativeFrozenCapture;

pub(crate) struct FrozenReader<R, D> {
    io: Stepped<R>,
    declaration: D,
}

impl<R: NativeRead, D: FrozenDeclaration> FrozenReader<R, D> {
    #[cfg(feature = "native-test-support")]
    pub(crate) fn fixture_session_mut(&mut self) -> &mut R {
        &mut self.io.session
    }
    #[cfg(any(test, feature = "native-test-support"))]
    pub(crate) fn session(&self) -> &R {
        &self.io.session
    }

    pub(crate) fn bind(io: R, declaration: D) -> Self {
        Self { io: Stepped::new(io), declaration }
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
        let frame = self.declaration.observe(&mut self.io).await;
        self.io.ended(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        self.io.begin_step(ReadStep::Recheck);
        let unchanged = self.declaration.verify(&mut self.io).await;
        self.io.ended(unchanged)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.io.session.source_metrics()
    }
    fn stopped_read(&self) -> Option<StoppedRead> {
        Some(self.io.stopped_read())
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

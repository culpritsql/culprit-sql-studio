//! One selected lock point shares Activity/native lock decoders and the held read owner.
use super::*;
use crate::read::OwnedRead;
#[cfg(any(test, feature = "native-test-support"))]
use crate::rows::Value;
#[cfg(test)]
use culprit_model::identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership};
#[cfg(any(test, feature = "native-test-support"))]
use culprit_mysql_knowledge::{
    activity::MysqlActivityPoint,
    blocking_capture::{BlockingCapture, BlockingDetail as Detail},
};
use culprit_mysql_knowledge::{
    frozen_capture::FrozenCapture, read_request::BlockingRequest, reads::capture::blocking::capture,
};
use culprit_protocol::NativeReadContext;
#[cfg(test)]
use culprit_protocol::activity::BlockingClosureStatus;
use culprit_protocol::read_metrics::ClientReadMetrics;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_protocol::request_work::RequestOrigin;
use culprit_read::NativeFrozenCapture;
#[cfg(any(test, feature = "native-test-support"))]
#[path = "blocking/metadata_context/tests.rs"]
mod metadata_context;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_mysql_knowledge::reads::capture::blocking::metadata_budget;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_mysql_knowledge::reads::capture::blocking::{MAX_QUERIES, METADATA_MAX_QUERIES, bounded_budget};
#[cfg(feature = "native-test-support")]
pub use metadata_context::acquire_blocking_fixture;
#[cfg(feature = "native-test-support")]
pub use tests::{RowHolder, acquire_row_lock_fixture};
pub(super) fn native_source(
    connector: Arc<Connector>,
    focus: BlockingRequest,
    budget: &CollectionBudget,
) -> super::FrozenReader {
    let budget = focus.bounded_budget(budget);
    Box::new(Reader {
        io: ReadSession::new(connector.clone(), budget.clone(), Scope::Server),
        connector,
        focus,
        budget,
        verified: None,
        generation: None,
    })
}
struct Reader<R = ReadSession> {
    io: R,
    connector: Arc<Connector>,
    focus: BlockingRequest,
    budget: CollectionBudget,
    verified: Option<NativeReadContext>,
    generation: Option<u64>,
}
#[async_trait::async_trait]
impl<R: OwnedRead> NativeFrozenCapture for Reader<R> {
    type Frame = FrozenCapture;
    type Work = ClientReadMetrics;

    async fn observe(&mut self) -> Result<FrozenCapture> {
        self.verified = None;
        self.generation = None;
        let captured = Box::pin(capture(&mut self.io, self.connector.as_ref(), &self.focus, &self.budget)).await?;
        self.generation = self.io.connection_generation();
        self.verified = Some(captured.frame.context.clone());
        Ok(FrozenCapture::Blocking(Box::new(captured)))
    }

    async fn verify(&mut self) -> Result<bool> {
        let Some(context) = &self.verified else { return Ok(false) };
        if let Some(profile) = self.connector.profile() {
            profile.guard.verify_final(context, self.io.connection_generation())?;
        }
        Ok(self.generation.is_some() && self.generation == self.io.connection_generation())
    }

    fn query_count(&self) -> u32 {
        self.io.query_count()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.read_metrics()
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        self.io.stopped_read()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
#[cfg(any(test, feature = "native-test-support"))]
pub(super) mod tests;

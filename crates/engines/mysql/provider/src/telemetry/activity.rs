//! A metadata baseline is verified and frozen before optional native investigations are scheduled.
use super::*;
use culprit_mysql_knowledge::frozen_capture::FrozenCapture;
use culprit_mysql_knowledge::reads::capture::activity::capture;
use culprit_protocol::NativeReadContext;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_protocol::activity::ActivityFrame;
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_read::NativeFrozenCapture;
#[cfg(any(test, feature = "native-test-support"))]
pub(super) mod tests;
#[cfg(any(test, feature = "native-test-support"))]
pub(super) use culprit_mysql_knowledge::reads::capture::activity::bounded_budget;
struct ActivityReader<R = ReadSession> {
    io: R,
    connector: Arc<Connector>,
    verified: Option<NativeReadContext>,
    budget: CollectionBudget,
    generation: Option<u64>,
    earlier_polls: LastPolls,
}

pub(super) fn native_source(
    connector: Arc<Connector>,
    budget: &CollectionBudget,
    earlier_polls: LastPolls,
) -> super::FrozenReader {
    Box::new(ActivityReader {
        io: ReadSession::new(connector.clone(), budget.clone(), Scope::Server),
        connector,
        verified: None,
        budget: budget.clone(),
        generation: None,
        earlier_polls,
    })
}

#[async_trait::async_trait]
impl<R: crate::read::OwnedRead> NativeFrozenCapture for ActivityReader<R> {
    type Frame = FrozenCapture;
    type Work = ClientReadMetrics;

    async fn observe(&mut self) -> Result<FrozenCapture> {
        self.verified = None;
        self.generation = None;
        let mut earlier = self.earlier_polls.get().map_or_else(EarlierPolls::default, |earlier| *earlier);
        let captured = capture(&mut self.io, self.connector.as_ref(), &self.budget, &mut earlier).await;
        // A poll that failed says which question it had better not ask again.
        self.earlier_polls.set(Arc::new(earlier));
        let captured = captured?;
        self.generation = self.io.connection_generation();
        self.verified = Some(captured.context.clone());
        Ok(FrozenCapture::Activity(Box::new(captured)))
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

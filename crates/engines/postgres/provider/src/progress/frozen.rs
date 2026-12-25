//! A focused native reader owns one profiled session through capture, verification and close.
use super::{pid, reader};
use culprit_model::{GrammarProfile, Result};
use culprit_pgwire_host::{Connector, NativeRead, ReadSession};
use culprit_postgres_knowledge::{
    reads::recipes::Releases,
    request_work::acquisition::{FocusedProgress, ProgressRead},
};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionBudget, SourceShutdown, request_work::NativeRequestOrigin};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};

pub struct ProgressReader<R = ReadSession> {
    io: R,
    host: String,
    port: u16,
    grammar: &'static GrammarProfile,
    focus: NativeRequestOrigin,
    mode: FocusedProgress,
    budget: CollectionBudget,
    approved: Option<Releases>,
    observed: bool,
}
impl ProgressReader {
    pub(crate) fn new(
        connector: Connector,
        mode: FocusedProgress,
        focus: NativeRequestOrigin,
        budget: CollectionBudget,
        guard: Option<NativeProfileGuard>,
        approved: Option<Releases>,
    ) -> Result<Self> {
        pid(&focus.as_origin().actor.session.id)?;
        let host = connector.host.clone();
        let port = connector.port;
        let grammar = connector.owner().grammar();
        let mut io = ReadSession::new(connector, budget.clone());
        if let Some(guard) = guard {
            io = io.with_profile(guard);
        }
        Ok(Self { io, host, port, grammar, focus, mode, budget, approved, observed: false })
    }
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for ProgressReader<R> {
    type Frame = ProgressRead;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<ProgressRead> {
        let focus = self.focus.as_origin();
        let mode = match self.mode {
            FocusedProgress::Maintenance => reader::Mode::Retained,
            FocusedProgress::CurrentWork => reader::Mode::CurrentWork,
        };
        let read = reader::capture(
            &mut self.io,
            reader::Endpoint { host: &self.host, port: self.port, approved: self.approved },
            pid(&focus.actor.session.id)?,
            Some(focus),
            &self.budget,
            mode,
            self.grammar,
        )
        .await?;
        self.observed = true;
        Ok(read)
    }
    async fn verify(&mut self) -> Result<bool> {
        Ok(self.observed)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.metrics()
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        self.io.stopped_read()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

#[cfg(any(test, feature = "native-test-support"))]
impl<R> ProgressReader<R> {
    pub fn fixture(io: R, mode: FocusedProgress, focus: NativeRequestOrigin, budget: CollectionBudget) -> Self {
        Self {
            io,
            host: "fixture.invalid".into(),
            port: 9,
            grammar: crate::DRIVER.owner().grammar(),
            mode,
            focus,
            budget,
            approved: None,
            observed: false,
        }
    }
}

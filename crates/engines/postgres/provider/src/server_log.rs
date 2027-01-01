//! One session reads the server's log, from where the last read ended.
use crate::{
    PostgresProvider,
    connect::Connector,
    read::{NativeRead, ReadSession},
};
use culprit_model::{Result, releases::Releases};
use culprit_postgres_knowledge::reads::server_log::{LogRead, capture};
use culprit_protocol::{CollectionBudget, SourceShutdown, followed_log::LogPositions, read_metrics::ClientReadMetrics};
use culprit_read::NativeFrozenCapture;
use std::sync::{Arc, Mutex, PoisonError};

/// How far the logs were read, as the capture knows it that opens the next source.
#[derive(Default)]
pub(crate) struct Followed(Mutex<Option<Arc<dyn LogPositions>>>);

impl PostgresProvider {
    pub fn follow_logs(&self, logs: Option<Arc<dyn LogPositions>>) {
        *self.followed.0.lock().unwrap_or_else(PoisonError::into_inner) = logs;
    }

    pub fn read_server_log(&self, budget: CollectionBudget, approved: Option<Releases>) -> LogReader {
        let positions = self.followed.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        LogReader::new(self.connector.clone(), budget, approved, positions)
    }
}

pub struct LogReader<R = ReadSession> {
    io: R,
    host: String,
    port: u16,
    budget: CollectionBudget,
    approved: Option<Releases>,
    positions: Option<Arc<dyn LogPositions>>,
    /// The connection of a read that is complete.
    observed: Option<Option<u64>>,
}

impl LogReader {
    fn new(
        connector: Connector,
        budget: CollectionBudget,
        approved: Option<Releases>,
        positions: Option<Arc<dyn LogPositions>>,
    ) -> Self {
        let (host, port) = (connector.host.clone(), connector.port);
        let io = ReadSession::new(connector, budget.clone());
        Self { io, host, port, budget, approved, positions, observed: None }
    }
}

#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for LogReader<R> {
    type Frame = LogRead;
    type Work = ClientReadMetrics;

    async fn observe(&mut self) -> Result<LogRead> {
        self.observed = None;
        let (server, positions) = ((&*self.host, self.port), self.positions.as_deref());
        let read = capture(&mut self.io, server, &self.budget, self.approved, positions).await?;
        self.observed = Some(self.io.connection_generation());
        Ok(read)
    }

    async fn verify(&mut self) -> Result<bool> {
        Ok(self.observed == Some(self.io.connection_generation()))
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

#[cfg(test)]
mod native_tests;

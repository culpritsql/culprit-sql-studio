//! Keep one PostgreSQL session, deadline and generation from the opening probe through shutdown.
use super::snapshot_io::SnapshotIo;
use culprit_model::{Result, releases::Releases};
use culprit_pgwire_host::{ReadSession, read::ApplicationReadScope};
use culprit_postgres_knowledge::{
    paged_capture::{PageHeader, PageRow},
    reads::{
        PageRead, native,
        paged::{EarlierStatements, PageObservation, PageRequest, PageStatement},
    },
    settings::cohort::PostgresSettingsContext,
};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, SnapshotRecheck, SourceShutdown, list_parts::Took,
    query_definitions::seen::SeenStatements, text_query::ReadBinding,
};
use culprit_read::{LastRead, NativePagedCapture, NativeProfileGuard, ReadBatch};
use std::sync::Arc;
use tokio::time::Instant;

/// The last complete read of the statement counters. Without one a read lists every statement.
pub type LastStatements = LastRead<EarlierStatements>;

pub struct PostgresSnapshotReader<R = ReadSession> {
    io: R,
    stream: Option<Stream>,
    generation: Option<u64>,
    /// When it sent its last statement.
    began: Instant,
    profile: Option<NativeProfileGuard>,
    last: LastStatements,
    /// What the polls have learned. None outside of the collector.
    seen: Option<Arc<dyn SeenStatements>>,
}

// Consume the previous state before awaiting IO. A cancelled operation can only be closed.
enum Stream {
    Pending(Box<PageRequest>),
    Ready(PageStatement, Box<PageObservation>),
    Reading(Box<PageObservation>),
    Drained(Box<PageObservation>),
}

impl PostgresSnapshotReader {
    /// It spends from what the other sessions of the scan have too.
    pub(crate) fn under_scope(mut self, scope: ApplicationReadScope) -> Self {
        self.io = self.io.under_scope(scope);
        self
    }

    pub(crate) fn new(
        connector: culprit_pgwire_host::Connector,
        read: PageRead,
        subject: CollectionSubject,
        budget: CollectionBudget,
        profile: Option<NativeProfileGuard>,
        approved: Option<Releases>,
        last: LastStatements,
    ) -> Self {
        let io = ReadSession::new(connector.clone(), budget.clone());
        let io = match &profile {
            Some(profile) => io.with_profile(profile.clone()),
            None => io,
        };

        let request = PageRequest {
            owner: connector.owner(),
            host: connector.host,
            port: connector.port,
            read,
            subject,
            budget,
            approved,
            earlier: last.get(),
        };
        Self::with_request(io, request, profile, last)
    }
}

impl<R> PostgresSnapshotReader<R> {
    fn with_request(io: R, request: PageRequest, profile: Option<NativeProfileGuard>, last: LastStatements) -> Self {
        let stream = Some(Stream::Pending(Box::new(request)));
        Self { io, stream, generation: None, began: Instant::now(), profile, last, seen: None }
    }

    pub fn with_seen_statements(mut self, seen: Option<Arc<dyn SeenStatements>>) -> Self {
        self.seen = seen;
        self
    }
}

#[cfg(any(test, feature = "native-test-support"))]
impl<R> PostgresSnapshotReader<R> {
    pub fn from_fixture(
        io: R,
        read: PageRead,
        subject: CollectionSubject,
        budget: CollectionBudget,
        profile: Option<NativeProfileGuard>,
    ) -> Self {
        let request = PageRequest {
            owner: crate::DRIVER.owner(),
            host: "fixture.invalid".into(),
            port: 5432,
            read,
            subject,
            budget,
            approved: None,
            earlier: None,
        };
        Self::with_request(io, request, profile, LastStatements::default())
    }
    /// Reads of the same provider follow one another.
    pub fn following(mut self, last: &LastStatements) -> Self {
        let Some(Stream::Pending(request)) = &mut self.stream else { panic!("an unopened fixture is required") };
        request.earlier = last.get();
        self.last = last.clone();
        self
    }
    pub fn fixture_io(&self) -> &R {
        &self.io
    }
    pub fn fixture_io_mut(&mut self) -> &mut R {
        &mut self.io
    }
    pub fn select_fixture(&mut self, read: PageRead, profile: Option<NativeProfileGuard>) {
        let Some(Stream::Pending(request)) = &mut self.stream else { panic!("an unopened fixture is required") };
        request.read = read;
        self.profile = profile;
    }
}
impl<R: SnapshotIo> PostgresSnapshotReader<R> {
    fn check_profile(&self) -> Result<()> {
        let current = self.io.connection_generation();
        if let Some(profile) = &self.profile {
            profile.check_connection(current)?;
        }
        if self.generation.is_some_and(|original| current != Some(original)) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }

    async fn send(&mut self, statement: PageStatement) -> Result<()> {
        tokio::time::sleep(statement.pause).await;
        self.began = Instant::now();
        self.io.begin_stream(&statement.sql, statement.limit, statement.parameter).await?;
        self.check_profile()
    }
}
#[async_trait::async_trait]
impl<R: SnapshotIo> NativePagedCapture for PostgresSnapshotReader<R> {
    type Row = PageRow;
    type Header = PageHeader;
    type Settings = PostgresSettingsContext;
    type Work = ClientReadMetrics;
    fn check_lifetime(&self) -> Result<()> {
        self.check_profile()
    }

    async fn describe(&mut self) -> Result<PageHeader> {
        self.check_profile()?;
        let Some(Stream::Pending(request)) = self.stream.take() else {
            return Err(native::invalid());
        };
        self.generation = self.io.connection_generation();
        let metadata = request.metadata(&mut self.io).await?;
        self.check_profile()?;
        self.generation = self.io.connection_generation();
        let binding = self.profile.as_ref().map(|guard| guard as &dyn ReadBinding);
        let (header, statement, observation) = request.describe(&mut self.io, metadata, binding).await?;
        self.check_profile()?;
        self.stream = Some(Stream::Ready(statement, Box::new(observation)));
        Ok(header)
    }
    async fn begin(&mut self) -> Result<()> {
        self.check_profile()?;
        let Some(Stream::Ready(statement, observation)) = self.stream.take() else {
            return Err(native::invalid());
        };
        self.send(statement).await?;
        self.stream = Some(Stream::Reading(observation));
        Ok(())
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<PageRow>> {
        self.check_profile()?;
        let Some(Stream::Reading(mut observation)) = self.stream.take() else {
            return Err(native::invalid());
        };
        loop {
            let answer = self.io.next_batch().await;
            let took = Took { statement: self.began.elapsed(), read: self.io.elapsed() };
            let (mut rows, next, ended) = match answer {
                Ok(batch) => {
                    self.check_profile()?;
                    let rows = observation.decode(&batch.rows, batch.complete)?;
                    let next = if batch.complete { observation.next_statement(took) } else { None };
                    (rows, next, batch.complete)
                }
                Err(error) => match observation.after_refusal(&error, took) {
                    Some(next) => (Vec::new(), next, true),
                    None => return Err(error),
                },
            };
            let complete = ended && next.is_none();
            if let Some(next) = next {
                self.send(next).await?;
            }
            if complete {
                rows.extend(observation.rest()?);
            }
            if complete && let Some(seen) = &self.seen {
                rows.extend(observation.known_statements(seen.as_ref()).await);
            }
            // The names of the tables aren't saved.
            if rows.is_empty() && !complete {
                continue;
            }
            self.stream = Some(if complete { Stream::Drained(observation) } else { Stream::Reading(observation) });
            return Ok(ReadBatch { rows, complete });
        }
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<PostgresSettingsContext>> {
        self.check_profile()?;
        let Some(Stream::Drained(observation)) = self.stream.take() else {
            return Err(native::invalid());
        };
        let metadata = observation.metadata(&mut self.io).await?;
        self.check_profile()?;
        let result = observation.recheck(&mut self.io, metadata).await?;
        self.check_profile()?;
        if let Some(guard) = &self.profile {
            let context = observation.completed_by(&result).ok_or_else(|| CollectionStop::SourceChanged.error())?;
            guard.verify_final(&context, self.io.connection_generation())?;
        }
        // Until a read is complete, the next one compares itself with the one before.
        if result.unchanged
            && let Some(read) = observation.remembered()
        {
            self.last.set(read);
        }
        Ok(result)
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
        self.stream = None;
        self.io.close().await
    }
}

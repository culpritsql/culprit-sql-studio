//! One explicitly admitted qualification lifetime. Ordinary sources never construct this reader.
use super::*;
use culprit_model::{Counter, NativeActivityIdentity, ObservationBounds};
use culprit_mssql_knowledge::resources::session_read::observation::{
    self as observed_session, PreparedSession, Sample,
};
use culprit_mssql_knowledge::resources::session_read::{
    MssqlSessionReadPoint, MssqlSessionReadWork, NativeReadSettlement, NativeReadWorkIssue,
    qualification::{Phase, Qualification},
};
use culprit_mssql_knowledge::row::require_primary;
use culprit_mssql_knowledge::session::SqlServerSession;
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{LocalResourceReadScope, SourceShutdown};
use std::sync::Mutex;

/// Shared by both native connections, including their actual session-setup batches.
pub(crate) struct Admission {
    budget: CollectionBudget,
    time: culprit_read::ReadTime,
    state: Mutex<Consumption>,
}
#[derive(Default)]
struct Consumption {
    queries: u32,
    bytes: u64,
    stopped: Option<CollectionStop>,
}
impl Admission {
    fn new(budget: CollectionBudget, record: culprit_read::SessionRecord) -> Result<Self> {
        budget.validate()?;
        Ok(Self {
            time: culprit_read::ReadTime::new(&budget, record),
            budget,
            state: Mutex::new(Consumption::default()),
        })
    }
    pub(super) fn start(&self) -> std::result::Result<(), CollectionStop> {
        let mut state = self.state.lock().map_err(|_| CollectionStop::CancellationUnconfirmed)?;
        if let Some(stop) = state.stopped {
            return Err(stop);
        }
        let stop = if self.time.remaining().is_zero() {
            Some(CollectionStop::TimedOut)
        } else if state.queries >= self.budget.max_queries {
            Some(CollectionStop::QueryLimit)
        } else {
            None
        };
        if let Some(stop) = stop {
            state.stopped = Some(stop);
            return Err(stop);
        }
        state.queries += 1;
        Ok(())
    }
    pub(super) fn charge(&self, bytes: usize) -> std::result::Result<(), CollectionStop> {
        let mut state = self.state.lock().map_err(|_| CollectionStop::CancellationUnconfirmed)?;
        if let Some(stop) = state.stopped {
            return Err(stop);
        }
        let Some(total) = state.bytes.checked_add(bytes as u64) else {
            state.stopped = Some(CollectionStop::ByteLimit);
            return Err(CollectionStop::ByteLimit);
        };
        state.bytes = total;
        if state.bytes > u64::from(self.budget.total_bytes) {
            state.stopped = Some(CollectionStop::ByteLimit);
            return Err(CollectionStop::ByteLimit);
        }
        Ok(())
    }
    fn stop(&self, reason: CollectionStop) {
        if let Ok(mut state) = self.state.lock() {
            state.stopped.get_or_insert(reason);
        }
    }
    fn remaining(&self) -> Result<()> {
        let state = self.state.lock().map_err(|_| CollectionStop::CancellationUnconfirmed.error())?;
        if let Some(stop) = state.stopped {
            return Err(stop.error());
        }
        if self.time.remaining().is_zero() {
            return Err(CollectionStop::TimedOut.error());
        }
        Ok(())
    }
}

/// The existing Pool calls this only immediately before its real SET batch.
pub(crate) struct SetupWork {
    admission: Option<Arc<Admission>>,
    profile: Option<culprit_read::NativeProfileGuard>,
    metrics: crate::read_metrics::Metrics,
    queries: std::sync::atomic::AtomicU32,
}
impl SetupWork {
    fn new(admission: Arc<Admission>) -> Self {
        Self {
            admission: Some(admission),
            profile: None,
            metrics: crate::read_metrics::Metrics::with_grammar(crate::conn::standalone_owner().grammar()),
            queries: Default::default(),
        }
    }
    pub(crate) fn observation() -> Self {
        Self {
            admission: None,
            profile: None,
            metrics: crate::read_metrics::Metrics::with_grammar(crate::conn::standalone_owner().grammar()),
            queries: Default::default(),
        }
    }
    pub(crate) fn for_profile(profile: culprit_read::NativeProfileGuard) -> Self {
        Self { profile: Some(profile), ..Self::observation() }
    }
    pub(crate) fn check_profile(&self) -> Result<()> {
        match &self.profile {
            Some(profile) => profile.ensure_active(),
            None => Ok(()),
        }
    }
    pub(crate) fn snapshot(&self) -> (u32, Option<culprit_protocol::read_metrics::ClientReadMetrics>) {
        (self.queries.load(std::sync::atomic::Ordering::Acquire), self.metrics.snapshot())
    }
    pub(crate) fn begin(&self, sql: &str) -> Result<SetupTask<'_>> {
        self.check_profile()?;
        if let Some(admission) = &self.admission {
            admission.start().map_err(CollectionStop::error)?;
        }
        self.queries.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let sql = crate::statement_origin::requested_batch(sql);
        Ok(SetupTask {
            work: self,
            template: self.metrics.begin(&sql),
            started: std::time::Instant::now(),
            finished: false,
        })
    }
}
pub(crate) struct SetupTask<'a> {
    work: &'a SetupWork,
    template: Option<String>,
    started: std::time::Instant,
    finished: bool,
}
impl SetupTask<'_> {
    pub(crate) fn finish(mut self, success: bool) {
        self.record(success);
    }
    fn record(&mut self, success: bool) {
        self.work.metrics.finish(
            self.template.as_deref(),
            self.started.elapsed(),
            &crate::read_metrics::Progress::default(),
            &culprit_read::ReadTaskOutcome { failed: !success, unconfirmed: !success, ..Default::default() },
        );
        if !success && let Some(admission) = &self.work.admission {
            admission.stop(CollectionStop::CancellationUnconfirmed);
        }
        self.finished = true;
    }
}
impl Drop for SetupTask<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.record(false);
        }
    }
}

pub(crate) trait QualificationSession: NativeStreamRead + Sized {
    fn accounting(&self) -> Option<Phase>;
    fn ready_for_transfer(&self, accounting: &Phase) -> Result<()>;
    fn confirmed_phase(&self) -> Result<Phase> {
        let phase = self.accounting().and_then(Phase::admit).ok_or_else(invalid_data)?;
        self.ready_for_transfer(&phase)?;
        Ok(phase)
    }
    fn into_source_phase(self) -> Self;
    fn session_work(&mut self) -> &mut session_work::SessionWork;
}
impl ReadSession {
    fn qualification(pool: Arc<Pool>, admission: Arc<Admission>) -> Self {
        let mut owner = Self::new(pool, admission.budget.clone());
        owner.connection_work = Some(Default::default());
        owner.time = admission.time.clone();
        owner.session_setup = Some(SetupWork::new(admission.clone()));
        owner.admission = Some(admission);
        owner
    }
}
impl QualificationSession for ReadSession {
    fn accounting(&self) -> Option<Phase> {
        Some(Phase {
            queries: self.queries(),
            client: self.client_metrics()?,
            session: self.native_work.snapshot(),
            session_setup: match &self.session_setup {
                Some(setup) => setup.metrics.snapshot()?,
                None => ClientReadMetrics::default(),
            },
        })
    }
    fn ready_for_transfer(&self, accounting: &Phase) -> Result<()> {
        if self.client.is_none()
            || self.active.is_some()
            || self.streaming.is_some()
            || self.acquiring
            || !self.cancellation_confirmed
            || accounting.client.active_tasks != 0
            || accounting.client.untracked_tasks != 0
            || accounting.client.has_unconfirmed_work()
            || accounting
                .session
                .as_ref()
                .is_some_and(|work| work.issue.is_some() || work.settlement == NativeReadSettlement::Unconfirmed)
            || accounting.client.templates.iter().any(|template| template.failures > 0)
            || accounting.session_setup.has_unconfirmed_work()
            || accounting.session_setup.templates.iter().any(|template| template.failures > 0)
        {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        self.pool.ensure_available()?;
        self.admission.as_ref().ok_or_else(invalid_data)?.remaining()
    }
    fn into_source_phase(mut self) -> Self {
        // Preparation accounting is sealed before this consumed transition. Only phase-local counters reset;
        // the client, acquisition history, pending first-query token and parent deadline keep their owner.
        self.queries = 0;
        self.metrics = crate::read_metrics::Metrics::with_grammar(self.pool.engine().grammar());
        self.native_work = session_work::SessionWork::default();
        self.session_setup = None;
        self
    }
    fn session_work(&mut self) -> &mut session_work::SessionWork {
        &mut self.native_work
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Unprepared,
    Preparing,
    Measuring,
    Finishing,
    Finished,
    Failed,
    Closed,
}
pub(crate) struct QualificationRead<R: QualificationSession = ReadSession> {
    owner: Option<R>,
    observer: R,
    admission: Arc<Admission>,
    host: String,
    port: u16,
    prepared: Option<PreparedSession>,
    preparation: Option<Phase>,
    stage: Stage,
    shutdown: Option<SourceShutdown>,
}
impl QualificationRead {
    pub(crate) fn new(pool: Arc<Pool>, budget: CollectionBudget, host: String, port: u16) -> Result<Self> {
        let admission = Arc::new(Admission::new(budget, pool.sessions.clone())?);
        let source = ReadSession::qualification(pool.clone(), admission.clone());
        let observer = ReadSession::qualification(pool, admission.clone());
        Ok(Self::with_sessions(source, observer, admission, host, port))
    }
}
impl<R: QualificationSession> QualificationRead<R> {
    fn with_sessions(owner: R, observer: R, admission: Arc<Admission>, host: String, port: u16) -> Self {
        Self {
            owner: Some(owner),
            observer,
            admission,
            host,
            port,
            prepared: None,
            preparation: None,
            stage: Stage::Unprepared,
            shutdown: None,
        }
    }
    fn owner(&mut self) -> ReadResult<&mut R> {
        self.owner.as_mut().ok_or(ReadError::Stopped(CollectionStop::CancellationUnconfirmed))
    }
    async fn start(&mut self) -> ReadResult<()> {
        if self.stage == Stage::Measuring {
            return Ok(());
        }
        if self.stage != Stage::Unprepared {
            return Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        }
        self.stage = Stage::Preparing;
        let result = self.prepare().await;
        if result.is_err() {
            self.stage = Stage::Failed;
        }
        result.map_err(ReadError::Source)
    }
    async fn prepare(&mut self) -> Result<()> {
        self.admission.remaining()?;
        let source = self.owner.as_mut().ok_or_else(invalid_data)?;
        let prepared =
            observed_session::prepare(source, &self.host, self.port, crate::activity::IdentityDetail::Endpoint).await?;
        if prepared.authority.activity.edition != crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE {
            return Err(invalid_data());
        }
        require_primary(prepared.context.database_writable)?;
        LocalResourceReadScope::from_context(&prepared.context)?;
        source.confirmed_phase()?;
        observed_session::observer_scope(&mut self.observer, &prepared.context, &self.host, self.port).await?;
        let before =
            observed_session::sample(&mut self.observer, &prepared.identity).await?.ok_or_else(invalid_data)?;
        if before.active {
            return Err(CollectionStop::SourceChanged.error());
        }
        let accounting = source.confirmed_phase()?;
        let source = self.owner.take().ok_or_else(invalid_data)?;
        self.owner = Some(source.into_source_phase());
        self.preparation = Some(accounting);
        self.prepared = Some(prepared);
        self.boundary(&before, 0)?;
        self.stage = Stage::Measuring;
        Ok(())
    }
    fn boundary(&mut self, sample: &Sample, ordinal: u32) -> Result<()> {
        let prepared = self.prepared.as_ref().ok_or_else(invalid_data)?;
        if sample.active || ObservationBounds::new(&prepared.context.observed_until, &sample.observed_at).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let mut authority = prepared.authority.clone();
        authority.activity.at = sample.observed_at.clone();
        let session = NativeActivityIdentity {
            id: prepared.identity.id.to_string(),
            generation: prepared.identity.login.clone(),
        };
        let source = self.owner.as_mut().ok_or_else(invalid_data)?;
        let generation = source.connection_generation().ok_or_else(invalid_data)?;
        source.session_work().source_boundary(
            &authority,
            session,
            MssqlSessionReadPoint {
                query_ordinal: ordinal,
                cpu_ms: Some(Counter::new(sample.counters.cpu_ms)),
                reads: Some(Counter::new(sample.counters.reads)),
                logical_reads: Some(Counter::new(sample.counters.logical_reads)),
                dirty_marks: Some(Counter::new(sample.counters.dirty_marks)),
                memory_pages: sample.memory_pages.map(Counter::new),
            },
            generation,
        );
        let work = source.source_metrics().and_then(|metrics| metrics.session).ok_or_else(invalid_data)?;
        if work.issue.is_some() {
            return Err(invalid_data());
        }
        Ok(())
    }
    fn result<T>(&mut self, result: ReadResult<T>) -> ReadResult<T> {
        if result.is_err() {
            self.stage = Stage::Failed;
        }
        result
    }
    async fn final_boundary(&mut self) -> Result<()> {
        self.admission.remaining()?;
        self.owner.as_ref().ok_or_else(invalid_data)?.confirmed_phase()?;
        let prepared = self.prepared.as_ref().ok_or_else(invalid_data)?;
        observed_session::observer_scope(&mut self.observer, &prepared.context, &self.host, self.port).await?;
        self.observer.confirmed_phase()?;
        let after = observed_session::sample(&mut self.observer, &prepared.identity).await?.ok_or_else(invalid_data)?;
        self.boundary(&after, self.queries())
    }
}
#[async_trait::async_trait]
impl<R: QualificationSession> SqlServerSession for QualificationRead<R> {
    fn observe_session_work(&mut self, observation: session_work::Observation) {
        if self.stage == Stage::Measuring
            && let Some(owner) = &mut self.owner
        {
            owner.observe_session_work(observation);
        }
    }

    fn declared_use(&self) -> ReadUse {
        self.owner.as_ref().map_or(ReadUse::EVERYTHING, SqlServerSession::declared_use)
    }

    fn when_busy(&self) -> culprit_protocol::recipes::WhenBusy {
        self.owner.as_ref().map(SqlServerSession::when_busy).unwrap_or_default()
    }

    fn measured_loads(&mut self, loads: culprit_protocol::read_metrics::ReadLoads) {
        if let Some(owner) = &mut self.owner {
            owner.measured_loads(loads);
        }
    }

    fn engine(&self) -> culprit_model::Engine {
        self.observer.engine()
    }

    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<Vec<Rec>> {
        self.start().await?;
        let result = self.owner()?.query(sql, parameters, limit).await;
        self.result(result)
    }
    async fn query_results(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        row_limits: &[usize],
    ) -> ReadResult<Vec<Vec<Rec>>> {
        self.start().await?;
        let result = self.owner()?.query_results(sql, parameters, row_limits).await;
        self.result(result)
    }
    fn queries(&self) -> u32 {
        if self.preparation.is_some() { self.owner.as_ref().map_or(0, SqlServerSession::queries) } else { 0 }
    }
    fn connection_generation(&self) -> Option<u64> {
        self.owner.as_ref().and_then(SqlServerSession::connection_generation)
    }
    async fn close(&mut self) -> SourceShutdown {
        if let Some(shutdown) = self.shutdown {
            return shutdown;
        }
        if self.stage != Stage::Finished
            && let Some(owner) = &mut self.owner
        {
            owner.session_work().poison(NativeReadWorkIssue::MissingFinalObservation);
        }
        // Close owns no SQL. Interrupted preparation/finish cannot be resumed or repaired by cleanup.
        let source = match &mut self.owner {
            Some(owner) => owner.close().await,
            None => SourceShutdown::Unconfirmed,
        };
        let observer = self.observer.close().await;
        let shutdown = if source == SourceShutdown::Unconfirmed || observer == SourceShutdown::Unconfirmed {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        };
        self.shutdown = Some(shutdown);
        self.stage = Stage::Closed;
        shutdown
    }
}

#[async_trait::async_trait]
impl<R: QualificationSession> NativeRead for QualificationRead<R> {
    fn source_metrics(&self) -> Option<crate::SourceReadMetrics> {
        let preparation = match &self.preparation {
            Some(preparation) => preparation.clone(),
            None => self.owner.as_ref()?.accounting().and_then(Phase::admit)?,
        };
        let mut metrics = if self.preparation.is_some() {
            self.owner.as_ref()?.source_metrics()?
        } else {
            crate::SourceReadMetrics::unqualified(ClientReadMetrics::default(), None)
        };
        let work = metrics.session.get_or_insert(MssqlSessionReadWork {
            qualification_work: None,
            settlement: NativeReadSettlement::Pending,
            issue: Some(NativeReadWorkIssue::MissingSession),
            interval: None,
        });
        if self.shutdown == Some(SourceShutdown::Unconfirmed) {
            work.settlement = NativeReadSettlement::Unconfirmed;
        }
        work.qualification_work = Some(Box::new(Qualification {
            aggregate_budget: self.admission.budget.clone(),
            preparation,
            observer: self.observer.accounting().and_then(Phase::admit)?,
        }));
        Some(metrics)
    }
    fn session_end(&self) -> crate::read::SessionEnd {
        self.owner.as_ref().map(NativeRead::session_end).unwrap_or_default()
    }
    async fn finish_measurement(&mut self) -> ReadResult<()> {
        if self.stage != Stage::Measuring {
            self.stage = Stage::Failed;
            if let Some(source) = &mut self.owner {
                source.session_work().poison(NativeReadWorkIssue::InvalidObservation);
            }
            return Err(ReadError::Source(invalid_data()));
        }
        self.stage = Stage::Finishing;
        let result = self.final_boundary().await;
        self.stage = if result.is_ok() { Stage::Finished } else { Stage::Failed };
        result.map_err(ReadError::Source)
    }
}
#[async_trait::async_trait]
impl<R: QualificationSession> NativeStreamRead for QualificationRead<R> {
    async fn begin_stream(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<()> {
        self.start().await?;
        let result = self.owner()?.begin_stream(sql, parameters, limit).await;
        self.result(result)
    }
    async fn next_batch(&mut self) -> ReadResult<ReadBatch> {
        if self.stage != Stage::Measuring {
            return Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        }
        let result = self.owner()?.next_batch().await;
        self.result(result)
    }
}
#[cfg(any(test, feature = "native-test-support"))]
mod scripted;
#[cfg(test)]
mod tests;
#[cfg(feature = "native-test-support")]
pub(crate) use scripted::scripted_reader;

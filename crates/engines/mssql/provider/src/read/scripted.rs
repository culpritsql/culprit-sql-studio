//! Supply one held native reader to a test provider. Only its query results cross this boundary.
use super::{
    AnswerLimits, NativeRead, NativeStreamRead, Output, Parameter, ReadBatch, ReadError, ReadOutcome, ReadResult,
    ReadSession, Results,
};
use crate::{MssqlProvider, value::Rec};
use culprit_model::{Environment, Result};
use culprit_mssql_knowledge::row::NativeRow;
use culprit_mssql_knowledge::session::{
    SqlServerSession,
    scripted::{FakeRead, Held, StandingClock, refused_only_this_statement, traced::ReadTrace},
};
use culprit_protocol::{CollectionStop, SourceShutdown, connection::ConnectionSpec};
use culprit_read::ReadTaskOutcome;
use std::sync::{Arc, Mutex, atomic::Ordering};

/// What a script is asked, with the limit of each result.
#[derive(Clone, Copy)]
pub(super) enum Question<'a> {
    Statement(usize),
    Batch(&'a [usize]),
}

enum Reader {
    Query(Box<dyn NativeRead + Sync>),
    Stream(Box<dyn NativeStreamRead + Sync>),
}

impl Reader {
    async fn answer(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        question: Question<'_>,
    ) -> ReadResult<Vec<Vec<Rec>>> {
        let session: &mut (dyn SqlServerSession + Sync) = match self {
            Self::Query(reader) => reader.as_mut(),
            Self::Stream(reader) => reader.as_mut(),
        };
        match question {
            Question::Statement(limit) => session.query(sql, parameters, limit).await.map(|rows| vec![rows]),
            Question::Batch(limits) => session.query_results(sql, parameters, limits).await,
        }
    }

    fn connection_generation(&self) -> Option<u64> {
        match self {
            Self::Query(reader) => reader.connection_generation(),
            Self::Stream(reader) => reader.connection_generation(),
        }
    }

    async fn close(&mut self) -> SourceShutdown {
        match self {
            Self::Query(reader) => reader.close().await,
            Self::Stream(reader) => reader.close().await,
        }
    }
}

pub type ScanReply = (std::result::Result<Vec<NativeRow>, ReadError>, Option<SourceShutdown>);
pub type ScanHandler = Arc<dyn Fn(&str, &[Parameter], usize) -> ScanReply + Send + Sync>;
type BatchReply = (ReadResult<Vec<Vec<NativeRow>>>, Option<SourceShutdown>);
pub type BatchHandler = Arc<dyn Fn(&str, &[Parameter], &[usize]) -> BatchReply + Send + Sync>;
/// Gives each connection a script of its own, for reads that ask the same server at the same moment.
pub type ConnectionHandler = Arc<dyn Fn() -> BatchHandler + Send + Sync>;

pub fn provider(
    host: &str,
    port: u16,
    generation: Option<u64>,
    replies: Vec<std::result::Result<Vec<NativeRow>, ReadError>>,
) -> Result<(MssqlProvider, Arc<ReadTrace>)> {
    provider_in_environment(host, port, Environment::Development, generation, replies)
}

pub fn provider_in_environment(
    host: &str,
    port: u16,
    environment: Environment,
    generation: Option<u64>,
    replies: Vec<std::result::Result<Vec<NativeRow>, ReadError>>,
) -> Result<(MssqlProvider, Arc<ReadTrace>)> {
    let reader = FakeRead::new(replies);
    let reader = match generation {
        Some(generation) => reader.with_generation(generation),
        None => reader.without_generation(),
    };
    let (reader, trace) = reader.traced();
    Ok((install_slot(host, port, environment, Slot::single(Reader::Query(Box::new(reader))))?, trace))
}

pub fn scan_provider(host: &str, port: u16, handler: ScanHandler) -> Result<MssqlProvider> {
    let single = move |sql: &str, parameters: &[Parameter], limits: &[usize]| {
        let [limit] = limits else { return (Err(ReadError::Stopped(CollectionStop::InvalidPage)), None) };
        let (reply, shutdown) = handler(sql, parameters, *limit);
        (reply.map(|rows| vec![rows]), shutdown)
    };
    batch_provider(host, port, Arc::new(single))
}

/// A script handles one dispatch at a time, including statements with several results.
pub fn batch_provider(host: &str, port: u16, handler: BatchHandler) -> Result<MssqlProvider> {
    connected_provider(host, port, Arc::new(move || handler.clone()))
}

pub fn connected_provider(host: &str, port: u16, connects: ConnectionHandler) -> Result<MssqlProvider> {
    install_slot(host, port, Environment::Development, Slot(SlotKind::Scan(connects)))
}

pub(crate) fn with_reader(host: &str, port: u16, reader: impl NativeRead + Sync + 'static) -> Result<MssqlProvider> {
    with_boxed(host, port, Reader::Query(Box::new(reader)))
}

pub(crate) fn with_stream_reader(
    host: &str,
    port: u16,
    reader: impl NativeStreamRead + Sync + 'static,
) -> Result<MssqlProvider> {
    with_boxed(host, port, Reader::Stream(Box::new(reader)))
}

fn with_boxed(host: &str, port: u16, reader: Reader) -> Result<MssqlProvider> {
    install_slot(host, port, Environment::Development, Slot::single(reader))
}

impl MssqlProvider {
    /// As if the connection had the option for it.
    pub fn asking_for_a_replica(mut self) -> Self {
        let pool = Arc::get_mut(&mut self.pool).expect("a new provider uniquely owns its native pool");
        pool.redirect.read_only_intent = true;
        self
    }
}

fn install_slot(host: &str, port: u16, environment: Environment, slot: Slot) -> Result<MssqlProvider> {
    let mut provider = MssqlProvider::new(&ConnectionSpec {
        engine: Some(culprit_mssql_knowledge::ID),
        host: host.into(),
        port: Some(port),
        user: Some("script".into()),
        environment,
        ..Default::default()
    })?;
    let pool = Arc::get_mut(&mut provider.pool).expect("a new provider uniquely owns its native pool");
    pool.script = Some(slot);
    Ok(provider)
}

enum SlotKind {
    Single(Mutex<Option<Reader>>),
    Scan(ConnectionHandler),
}

pub(crate) struct Slot(SlotKind);

impl Slot {
    fn single(reader: Reader) -> Self {
        Self(SlotKind::Single(Mutex::new(Some(reader))))
    }

    pub(super) fn claim(&self) -> Session {
        // A server that answers by what it is asked is measured like a real one.
        let measured = matches!(self.0, SlotKind::Scan(_));
        let reader = match &self.0 {
            SlotKind::Single(slot) => slot.lock().unwrap().take(),
            SlotKind::Scan(connects) => Some(Reader::Stream(Box::new(RoutedRead::new(connects())))),
        };
        Session {
            reader,
            measured,
            retired_reader: None,
            active: None,
            active_generation: None,
            pending: false,
            shutdown: None,
            clock: StandingClock::default(),
        }
    }
}

struct RoutedRead {
    handler: BatchHandler,
    queries: u32,
    shutdown: SourceShutdown,
    held: Held,
    /// The answer to a statement whose rows are read as they arrive. They all arrive at once.
    streamed: Vec<Rec>,
}

impl RoutedRead {
    fn new(handler: BatchHandler) -> Self {
        Self { handler, queries: 0, shutdown: SourceShutdown::Quiescent, held: Held::new(1), streamed: vec![] }
    }
}

#[async_trait::async_trait]
impl SqlServerSession for RoutedRead {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        crate::conn::standalone_owner()
    }

    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, row_limit: usize) -> ReadResult<Vec<Rec>> {
        let [rows] = culprit_mssql_knowledge::session::results(self, sql, parameters, [row_limit]).await?;
        Ok(rows)
    }

    async fn query_results(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        row_limits: &[usize],
    ) -> ReadResult<Vec<Vec<Rec>>> {
        self.queries += 1;
        self.held.before_query(None)?;
        let (result, shutdown) = (self.handler)(sql, &parameters, row_limits);
        self.held.after_query(&result, None);
        if shutdown == Some(SourceShutdown::Unconfirmed) {
            self.shutdown = SourceShutdown::Unconfirmed;
        }
        result
    }

    fn queries(&self) -> u32 {
        self.queries
    }

    fn connection_generation(&self) -> Option<u64> {
        self.held.generation()
    }

    async fn close(&mut self) -> SourceShutdown {
        self.shutdown
    }
}

impl NativeRead for RoutedRead {}

#[async_trait::async_trait]
impl NativeStreamRead for RoutedRead {
    async fn begin_stream(&mut self, sql: &str, parameters: Vec<Parameter>, row_limit: usize) -> ReadResult<()> {
        self.streamed = self.query(sql, parameters, row_limit).await?;
        Ok(())
    }

    async fn next_batch(&mut self) -> ReadResult<ReadBatch> {
        Ok(ReadBatch { rows: std::mem::take(&mut self.streamed), complete: true })
    }
}

type ScriptedActive = tokio::task::JoinHandle<(Reader, ReadResult<Results>)>;

pub(super) struct Session {
    reader: Option<Reader>,
    measured: bool,
    retired_reader: Option<Reader>,
    active: Option<ScriptedActive>,
    active_generation: Option<u64>,
    pending: bool,
    shutdown: Option<SourceShutdown>,
    pub(super) clock: StandingClock,
}

impl Session {
    fn ready(&self) -> ReadResult<()> {
        if self.pending || self.active.is_some() {
            return Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        }
        if self.reader.is_none() || self.shutdown.is_some() {
            return Err(ReadError::Stopped(CollectionStop::SourceUnavailable));
        }
        Ok(())
    }

    pub(super) fn has_active(&self) -> bool {
        self.active.is_some()
    }

    pub(super) fn pending(&self) -> bool {
        self.pending || self.active.is_some()
    }

    pub(super) fn generation(&self) -> Option<u64> {
        if self.shutdown.is_some() {
            return None;
        }
        if self.active.is_some() {
            return self.active_generation;
        }
        self.reader.as_ref()?.connection_generation()
    }

    pub(super) async fn close(&mut self) -> SourceShutdown {
        if let Some(reader) = self.reader.take() {
            self.retired_reader = Some(reader);
        }
        if let Some(reader) = self.retired_reader.as_mut() {
            let shutdown = reader.close().await;
            self.shutdown = Some(match (self.shutdown, shutdown) {
                (Some(SourceShutdown::Unconfirmed), _) | (_, SourceShutdown::Unconfirmed) => {
                    SourceShutdown::Unconfirmed
                }
                _ => shutdown,
            });
            self.pending = false;
        }
        self.shutdown.unwrap_or(SourceShutdown::Quiescent)
    }
}

struct ScriptedStreamQuery {
    sql: String,
    parameters: Vec<Parameter>,
    row_limit: usize,
    byte_limit: usize,
    output: Output,
    admission: Option<Arc<super::qualification::Admission>>,
    profile: Option<culprit_read::NativeProfileGuard>,
}

impl ReadSession {
    pub(super) async fn scripted_query(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        question: Question<'_>,
    ) -> ReadResult<Vec<Vec<Rec>>> {
        self.script.as_ref().unwrap().ready()?;
        let timeout = self.admit()?;
        let script = self.script.as_mut().unwrap();
        script.pending = true;
        let template = if script.measured { self.metrics.begin(sql) } else { None };
        let started = std::time::Instant::now();
        let answer =
            tokio::time::timeout(timeout, script.reader.as_mut().unwrap().answer(sql, parameters, question)).await;
        script.pending = answer.is_err();
        let result = answer.unwrap_or(Err(ReadError::Stopped(CollectionStop::TimedOut)));
        if let Some(template) = &template {
            let progress = crate::read_metrics::Progress::default();
            let outcome = match &result {
                Ok(results) => {
                    results.iter().flatten().for_each(|_| progress.row_arrived());
                    progress.drained.store(true, Ordering::Relaxed);
                    Default::default()
                }
                Err(ReadError::Stopped(reason)) => ReadTaskOutcome::stopped(*reason),
                Err(ReadError::Source(_)) => ReadTaskOutcome { failed: true, ..Default::default() },
            };
            self.metrics.finish(Some(template), started.elapsed(), &progress, &outcome);
        }
        if !script.pending && script.generation().is_none() {
            self.session_ended(&result);
        }
        let results = result?;
        let limits = match &question {
            Question::Statement(limit) => std::slice::from_ref(limit),
            Question::Batch(limits) => *limits,
        };
        if results.len() != limits.len() {
            return Err(ReadError::Stopped(CollectionStop::InvalidPage));
        }
        let mut budget = AnswerLimits::of_batch(limits, self.budget.page_bytes);
        for rows in &results {
            budget.begin_result()?;
            for row in rows {
                budget.row_started()?;
                budget.charge_values(row.value_bytes())?;
            }
        }
        Ok(results)
    }

    pub(super) fn start_scripted_stream(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        row_limit: usize,
        byte_limit: usize,
        output: Output,
    ) -> ReadResult<(tokio::sync::oneshot::Sender<()>, Option<u64>)> {
        let script = self.script.as_ref().unwrap();
        script.ready()?;
        if !matches!(script.reader, Some(Reader::Stream(_))) {
            return Err(ReadError::Stopped(CollectionStop::InvalidPage));
        }
        let _ = self.admit()?;
        let timeout = self.remaining_statement_time()?;
        let script = self.script.as_mut().unwrap();
        let reader = script.reader.take().unwrap();
        let generation = reader.connection_generation();
        script.active_generation = generation;
        let (owner, cancelled) = tokio::sync::oneshot::channel::<()>();
        let query = ScriptedStreamQuery {
            sql: sql.to_owned(),
            parameters,
            row_limit,
            byte_limit,
            output,
            admission: self.admission.clone(),
            profile: self.profile.clone(),
        };
        let template = self.metrics.begin(sql);
        let metrics = self.metrics.clone();
        script.active = Some(tokio::spawn(read_scripted_owned(reader, query, timeout, cancelled, metrics, template)));
        Ok((owner, generation))
    }

    pub(super) async fn finish_scripted_active(&mut self) -> ReadResult<Results> {
        let handle = self.script.as_mut().unwrap().active.as_mut().expect("the scripted session owns its stream task");
        let joined = handle.await;
        let script = self.script.as_mut().unwrap();
        script.active.take();
        script.active_generation = None;
        let (reader, result) = match joined {
            Ok(outcome) => outcome,
            Err(_) => {
                self.cancellation_confirmed = false;
                self.pool.mark_uncertain();
                return Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
            }
        };
        if result.as_ref().is_err_and(ReadError::is_unconfirmed) {
            self.cancellation_confirmed = false;
            self.pool.mark_uncertain();
        }
        if result.as_ref().map_or_else(refused_only_this_statement, |_| true) {
            script.reader = Some(reader);
        } else {
            script.retired_reader = Some(reader);
            self.session_ended(&result);
        }
        self.observe_work();
        result
    }
}

async fn read_scripted_owned(
    mut reader: Reader,
    query: ScriptedStreamQuery,
    timeout: std::time::Duration,
    cancelled: tokio::sync::oneshot::Receiver<()>,
    metrics: crate::read_metrics::Metrics,
    template: Option<String>,
) -> (Reader, ReadResult<Results>) {
    let started = std::time::Instant::now();
    let progress = Arc::new(crate::read_metrics::Progress::default());
    let retention = query.output.retention_control();
    let outcome = if query.profile.as_ref().is_some_and(|profile| profile.ensure_active().is_err()) {
        ReadOutcome::QuiescentStop(CollectionStop::SourceChanged)
    } else {
        super::finish_or_interrupt(
            read_scripted(&mut reader, query, progress.clone()),
            timeout,
            cancelled,
            retention,
            &progress,
        )
        .await
    };
    let mut accounting = crate::read_metrics::requested(&outcome);
    let result = match outcome {
        ReadOutcome::Completed(answer) => Ok(answer),
        ReadOutcome::QuiescentStop(reason) => Err(ReadError::Stopped(reason)),
        ReadOutcome::Refused(error) => Err(ReadError::Source(error)),
        ReadOutcome::NeedsAttention(error) if progress.drained.load(Ordering::Relaxed) => Err(error),
        ReadOutcome::NeedsAttention(ReadError::Stopped(CollectionStop::Cancelled)) => {
            Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed))
        }
        ReadOutcome::NeedsAttention(error) => Err(error),
    };
    accounting.failed = result.is_err();
    accounting.unconfirmed = result.as_ref().is_err_and(ReadError::is_unconfirmed);
    metrics.finish(template.as_deref(), started.elapsed(), &progress, &accounting);
    (reader, result)
}

async fn read_scripted(
    reader: &mut Reader,
    request: ScriptedStreamQuery,
    progress: Arc<crate::read_metrics::Progress>,
) -> ReadResult<Results> {
    let ScriptedStreamQuery { sql, parameters, row_limit, byte_limit, mut output, admission, profile: _ } = request;
    let Reader::Stream(stream) = reader else {
        return Err(ReadError::Stopped(CollectionStop::InvalidPage));
    };
    stream.begin_stream(&sql, parameters, row_limit).await?;
    let mut budget = culprit_protocol::ReadBudget::new(row_limit, byte_limit);
    loop {
        if output.discarding() {
            return Err(ReadError::Stopped(CollectionStop::Cancelled));
        }
        let batch = stream.next_batch().await?;
        for row in batch.rows {
            if output.discarding() {
                return Err(ReadError::Stopped(CollectionStop::Cancelled));
            }
            budget.row_started().map_err(|error| ReadError::Stopped(CollectionStop::from_error(&error)))?;
            progress.row_arrived();
            let row_bytes = row.value_bytes();
            progress.bytes.fetch_add(row_bytes as u64, Ordering::Relaxed);
            if let Some(admission) = &admission {
                admission.charge(row_bytes).map_err(ReadError::Stopped)?;
            }
            budget.charge_values(row_bytes).map_err(|error| ReadError::Stopped(CollectionStop::from_error(&error)))?;
            output.push(row, row_bytes).await?;
        }
        if batch.complete {
            break;
        }
    }
    progress.drained.store(true, Ordering::Relaxed);
    Ok(output.finish().await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{read::ReadBatch, telemetry::StreamScript, value::Val};
    use culprit_model::plan::digest;
    use culprit_mssql_knowledge::row::NativeRow;
    use culprit_protocol::{CollectionBudget, NativeReadContext};
    use culprit_read::{NativeProfileApproval, NativeProfileGuard};
    use std::{
        collections::VecDeque,
        sync::atomic::{AtomicBool, AtomicU32},
        time::Duration,
    };

    fn text_row(value: &str) -> NativeRow {
        NativeRow::of(&[("payload", Val::Text(value.into()))])
    }

    fn stop_of<T>(result: ReadResult<T>) -> CollectionStop {
        match result {
            Err(ReadError::Stopped(stop)) => stop,
            Err(ReadError::Source(error)) => CollectionStop::from_error(&error),
            Ok(_) => panic!("expected stopped read"),
        }
    }

    #[tokio::test]
    async fn a_routed_batch_keeps_empty_results_and_shuts_down_after_a_late_error() {
        let handler: BatchHandler = Arc::new(|_, _, limits| match limits {
            [3, 1] => (Ok(vec![vec![], vec![text_row("second")]]), None),
            [1, 1] => (Err(ReadError::Stopped(CollectionStop::TimedOut)), Some(SourceShutdown::Unconfirmed)),
            _ => panic!("unexpected batch limits {limits:?}"),
        });
        let mut reader = RoutedRead::new(handler);
        let [first, second] =
            culprit_mssql_knowledge::session::results(&mut reader, "/* culprit */ SELECT 1; SELECT 2", vec![], [3, 1])
                .await
                .unwrap();
        assert!(first.is_empty());
        assert_eq!(second.len(), 1);
        assert_eq!(reader.queries(), 1);
        let failed = reader.query_results("/* culprit */ SELECT 1; SELECT 2", vec![], &[1, 1]).await;
        assert_eq!(stop_of(failed), CollectionStop::TimedOut);
        assert_eq!(reader.queries(), 2);
        assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
    }

    struct ToggleApproval(Arc<AtomicBool>);
    impl NativeProfileApproval for ToggleApproval {
        fn approval_is_active(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
        fn matches_native_context(&self, _: &NativeReadContext) -> bool {
            true
        }
    }

    struct DelayedStream {
        batches: VecDeque<(Duration, ReadResult<ReadBatch>)>,
        closed: Arc<AtomicU32>,
    }

    #[async_trait::async_trait]
    impl SqlServerSession for DelayedStream {
        fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
            culprit_protocol::recipes::ReadUse::EVERYTHING
        }
        fn engine(&self) -> culprit_model::Engine {
            crate::conn::standalone_owner()
        }
        async fn query(&mut self, _: &str, _: Vec<Parameter>, _: usize) -> ReadResult<Vec<Rec>> {
            panic!("unexpected buffered query")
        }
        fn queries(&self) -> u32 {
            1
        }
        fn connection_generation(&self) -> Option<u64> {
            Some(1)
        }
        async fn close(&mut self) -> SourceShutdown {
            self.closed.fetch_add(1, Ordering::SeqCst);
            SourceShutdown::Quiescent
        }
    }

    impl NativeRead for DelayedStream {}

    #[async_trait::async_trait]
    impl NativeStreamRead for DelayedStream {
        async fn begin_stream(&mut self, _: &str, _: Vec<Parameter>, _: usize) -> ReadResult<()> {
            Ok(())
        }
        async fn next_batch(&mut self) -> ReadResult<ReadBatch> {
            let (delay, batch) = self.batches.pop_front().expect("delayed batch");
            tokio::time::sleep(delay).await;
            batch
        }
    }

    #[tokio::test]
    async fn incomplete_stream_close_and_drop_report_unconfirmed_shutdown() {
        for read_first_batch in [false, true] {
            let script = StreamScript {
                generation: Some(1),
                batches: vec![
                    Ok(culprit_read::ReadBatch { rows: vec![text_row("one")], complete: false }),
                    Ok(culprit_read::ReadBatch { rows: vec![text_row("two")], complete: true }),
                ],
                ..Default::default()
            };
            let (provider, trace) = script.provider("fixture.invalid", 1433).unwrap();
            let budget = CollectionBudget { page_rows: 1, ..CollectionBudget::default() };
            let mut session = ReadSession::new(provider.pool.clone(), budget);
            session.begin_stream("SELECT /* culprit */ 1", vec![], 10).await.unwrap();
            if read_first_batch {
                let first = session.next_batch().await.unwrap();
                assert_eq!(first.rows.len(), 1);
                assert!(!first.complete);
            }
            assert_eq!(session.close().await, SourceShutdown::Unconfirmed);
            assert_eq!(trace.close_count(), 1);
            assert_eq!(provider.pool.source_shutdown(), SourceShutdown::Unconfirmed);
        }

        let script = StreamScript {
            generation: Some(1),
            batches: vec![
                Ok(culprit_read::ReadBatch { rows: vec![text_row("one")], complete: false }),
                Ok(culprit_read::ReadBatch { rows: vec![text_row("two")], complete: true }),
            ],
            ..Default::default()
        };
        let (provider, _) = script.provider("fixture.invalid", 1433).unwrap();
        let budget = CollectionBudget { page_rows: 1, ..CollectionBudget::default() };
        {
            let mut session = ReadSession::new(provider.pool.clone(), budget);
            session.begin_stream("SELECT /* culprit */ 1", vec![], 10).await.unwrap();
            let first = session.next_batch().await.unwrap();
            assert!(!first.complete);
        }
        assert_eq!(provider.pool.source_shutdown(), SourceShutdown::Unconfirmed);
    }

    #[tokio::test]
    async fn mid_stream_row_or_byte_limit_retires_reader_and_forbids_further_reads() {
        let row_script = StreamScript {
            generation: Some(7),
            batches: vec![
                Ok(culprit_read::ReadBatch { rows: vec![text_row("a"), text_row("b")], complete: false }),
                Ok(culprit_read::ReadBatch { rows: vec![text_row("c")], complete: true }),
            ],
            ..Default::default()
        };
        let (provider, trace) = row_script.provider("fixture.invalid", 1433).unwrap();
        let budget = CollectionBudget { page_rows: 1, ..CollectionBudget::default() };
        let mut session = ReadSession::new(provider.pool.clone(), budget);
        session.begin_stream("SELECT /* culprit */ 1", vec![], 2).await.unwrap();
        let first = session.next_batch().await.unwrap();
        assert_eq!(first.rows.len(), 1);
        assert!(!first.complete);
        assert_eq!(stop_of(session.next_batch().await), CollectionStop::RowLimit);
        assert_eq!(session.connection_generation(), None);
        assert_eq!(
            stop_of(session.query("SELECT /* culprit */ 2", vec![], 1).await),
            CollectionStop::SourceUnavailable
        );
        assert_eq!(
            stop_of(session.begin_stream("SELECT /* culprit */ 3", vec![], 1).await),
            CollectionStop::SourceUnavailable
        );
        let _ = session.close().await;
        assert_eq!(trace.close_count(), 1);

        let byte_script = StreamScript {
            generation: Some(7),
            batches: vec![
                Ok(culprit_read::ReadBatch {
                    rows: vec![text_row(&"x".repeat(25)), text_row(&"y".repeat(25))],
                    complete: false,
                }),
                Ok(culprit_read::ReadBatch { rows: vec![text_row(&"z".repeat(25))], complete: true }),
            ],
            ..Default::default()
        };
        let (provider, trace) = byte_script.provider("fixture.invalid", 1433).unwrap();
        let budget = CollectionBudget { page_rows: 1, page_bytes: 64, total_bytes: 60, ..CollectionBudget::default() };
        let mut session = ReadSession::new(provider.pool.clone(), budget);
        session.begin_stream("SELECT /* culprit */ 1", vec![], 10).await.unwrap();
        let first = session.next_batch().await.unwrap();
        assert_eq!(first.rows.len(), 1);
        assert!(!first.complete);
        assert_eq!(stop_of(session.next_batch().await), CollectionStop::ByteLimit);
        assert_eq!(session.connection_generation(), None);
        assert_eq!(
            stop_of(session.query("SELECT /* culprit */ 2", vec![], 1).await),
            CollectionStop::SourceUnavailable
        );
        assert_eq!(
            stop_of(session.begin_stream("SELECT /* culprit */ 3", vec![], 1).await),
            CollectionStop::SourceUnavailable
        );
        let _ = session.close().await;
        assert_eq!(trace.close_count(), 1);
    }

    #[tokio::test]
    async fn streaming_page_rows_page_bytes_and_total_bytes_come_from_output_and_session_budget() {
        let rows: Vec<_> = (0..5).map(|i| text_row(&format!("row-{i:02}"))).collect();
        let script = StreamScript {
            generation: Some(1),
            batches: vec![Ok(culprit_read::ReadBatch { rows, complete: true })],
            ..Default::default()
        };
        let (provider, trace) = script.provider("fixture.invalid", 1433).unwrap();
        let budget =
            CollectionBudget { page_rows: 2, page_bytes: 1024, total_bytes: 4096, ..CollectionBudget::default() };
        let mut session = ReadSession::new(provider.pool.clone(), budget);
        session.begin_stream("SELECT /* culprit */ 1", vec![], 10).await.unwrap();
        let mut shapes = Vec::new();
        loop {
            let batch = session.next_batch().await.unwrap();
            shapes.push((batch.rows.len(), batch.complete));
            if batch.complete {
                break;
            }
        }
        assert_eq!(shapes, vec![(2, false), (2, false), (1, true)]);
        assert_eq!(session.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);

        let rows = vec![text_row(&"a".repeat(30)), text_row(&"b".repeat(30)), text_row(&"c".repeat(30))];
        let script = StreamScript {
            generation: Some(1),
            batches: vec![Ok(culprit_read::ReadBatch { rows, complete: true })],
            ..Default::default()
        };
        let (provider, _) = script.provider("fixture.invalid", 1433).unwrap();
        let budget =
            CollectionBudget { page_rows: 10, page_bytes: 45, total_bytes: 4096, ..CollectionBudget::default() };
        let mut session = ReadSession::new(provider.pool.clone(), budget);
        session.begin_stream("SELECT /* culprit */ 1", vec![], 10).await.unwrap();
        let mut sizes = Vec::new();
        loop {
            let batch = session.next_batch().await.unwrap();
            sizes.push((batch.rows.len(), batch.complete));
            if batch.complete {
                break;
            }
        }
        assert_eq!(sizes, vec![(1, false), (1, false), (1, true)]);
        assert_eq!(session.close().await, SourceShutdown::Quiescent);

        let oversized = StreamScript {
            generation: Some(1),
            batches: vec![Ok(culprit_read::ReadBatch { rows: vec![text_row(&"z".repeat(80))], complete: true })],
            ..Default::default()
        };
        let (provider, _) = oversized.provider("fixture.invalid", 1433).unwrap();
        let budget =
            CollectionBudget { page_rows: 10, page_bytes: 40, total_bytes: 4096, ..CollectionBudget::default() };
        let mut session = ReadSession::new(provider.pool.clone(), budget);
        session.begin_stream("SELECT /* culprit */ 1", vec![], 10).await.unwrap();
        assert_eq!(stop_of(session.next_batch().await), CollectionStop::ByteLimit);
        assert_eq!(
            stop_of(session.query("SELECT /* culprit */ 2", vec![], 1).await),
            CollectionStop::SourceUnavailable
        );
        let _ = session.close().await;
    }

    #[tokio::test(start_paused = true)]
    async fn single_statement_deadline_applies_across_entire_stream_not_per_batch() {
        let closed = Arc::new(AtomicU32::new(0));
        let stream = DelayedStream {
            batches: VecDeque::from([
                (
                    Duration::from_millis(60),
                    Ok(ReadBatch { rows: vec![text_row("first"), text_row("second")], complete: false }),
                ),
                (Duration::from_millis(60), Ok(ReadBatch { rows: vec![text_row("third")], complete: true })),
            ]),
            closed: closed.clone(),
        };
        let provider = with_stream_reader("fixture.invalid", 1433, stream).unwrap();
        let budget = CollectionBudget {
            page_rows: 1,
            statement_timeout_ms: 100,
            total_timeout_ms: 5_000,
            ..CollectionBudget::default()
        };
        let mut session = ReadSession::new(provider.pool.clone(), budget);
        session.begin_stream("SELECT /* culprit */ 1", vec![], 10).await.unwrap();
        let first = session.next_batch().await.unwrap();
        assert_eq!(first.rows.len(), 1);
        assert!(!first.complete);
        assert_eq!(stop_of(session.next_batch().await), CollectionStop::TimedOut);
        assert_eq!(
            stop_of(session.query("SELECT /* culprit */ 2", vec![], 1).await),
            CollectionStop::SourceUnavailable
        );
        let metrics = session.source_metrics().unwrap().client;
        assert_eq!(metrics.templates.len(), 1);
        assert_eq!(metrics.templates[0].timeouts, 1);
        let _ = session.close().await;
        assert_eq!(closed.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn scripted_stream_records_read_metrics_and_honors_profile_ensure_active() {
        let sql = "SELECT /* culprit */ 1 AS payload";
        let rows = vec![text_row("alpha"), text_row("beta")];
        let expected_bytes: usize = rows.iter().map(Rec::value_bytes).sum();
        let script = StreamScript {
            generation: Some(1),
            batches: vec![Ok(culprit_read::ReadBatch { rows, complete: true })],
            ..Default::default()
        };
        let (provider, trace) = script.provider("fixture.invalid", 1433).unwrap();
        let mut session = ReadSession::new(provider.pool.clone(), CollectionBudget::default());
        session.begin_stream(sql, vec![], 10).await.unwrap();
        let batch = session.next_batch().await.unwrap();
        assert_eq!(batch.rows.len(), 2);
        assert!(batch.complete);
        let metrics = session.source_metrics().unwrap().client;
        assert_eq!(metrics.active_tasks, 0);
        assert_eq!(metrics.untracked_tasks, 0);
        assert_eq!(metrics.templates.len(), 1);
        assert_eq!(metrics.templates[0].template_id, digest(sql.as_bytes()));
        assert_eq!(metrics.templates[0].completed_tasks, 1);
        assert_eq!(metrics.templates[0].failures, 0);
        assert_eq!(metrics.templates[0].rows_decoded, culprit_model::Counter::new(2));
        assert_eq!(metrics.templates[0].charged_value_bytes, culprit_model::Counter::new(expected_bytes as u64));
        assert_eq!(session.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);

        let active = Arc::new(AtomicBool::new(true));
        let guard = NativeProfileGuard::new(Arc::new(ToggleApproval(active.clone())));
        let script = StreamScript {
            generation: Some(1),
            batches: vec![Ok(culprit_read::ReadBatch { rows: vec![text_row("never")], complete: true })],
            ..Default::default()
        };
        let (provider, trace) = script.provider("fixture.invalid", 1433).unwrap();
        let mut session = ReadSession::new(provider.pool.clone(), CollectionBudget::default()).with_profile(guard);
        session.begin_stream(sql, vec![], 10).await.unwrap();
        active.store(false, Ordering::SeqCst);
        assert_eq!(stop_of(session.next_batch().await), CollectionStop::SourceChanged);
        assert_eq!(trace.stream_count(), 0);
        let metrics = session.source_metrics().unwrap().client;
        assert_eq!(metrics.templates.len(), 1);
        assert_eq!(metrics.templates[0].failures, 1);
        let _ = session.close().await;
    }

    #[tokio::test]
    async fn second_begin_stream_while_open_is_refused_with_cancellation_unconfirmed() {
        let script = StreamScript {
            generation: Some(1),
            batches: vec![
                Ok(culprit_read::ReadBatch { rows: vec![text_row("one")], complete: false }),
                Ok(culprit_read::ReadBatch { rows: vec![text_row("two")], complete: true }),
            ],
            ..Default::default()
        };
        let (provider, trace) = script.provider("fixture.invalid", 1433).unwrap();
        let budget = CollectionBudget { page_rows: 1, ..CollectionBudget::default() };
        let mut session = ReadSession::new(provider.pool.clone(), budget);
        session.begin_stream("SELECT /* culprit */ 1", vec![], 10).await.unwrap();
        let first = session.next_batch().await.unwrap();
        assert!(!first.complete);
        assert_eq!(
            stop_of(session.begin_stream("SELECT /* culprit */ 2", vec![], 10).await),
            CollectionStop::CancellationUnconfirmed
        );
        assert_eq!(
            stop_of(session.query("SELECT /* culprit */ 3", vec![], 1).await),
            CollectionStop::CancellationUnconfirmed
        );
        assert_eq!(trace.stream_count(), 1);
        assert_eq!(session.close().await, SourceShutdown::Unconfirmed);
        assert_eq!(trace.close_count(), 1);
        assert_eq!(session.close().await, SourceShutdown::Unconfirmed);
        assert_eq!(trace.close_count(), 2);
    }
}

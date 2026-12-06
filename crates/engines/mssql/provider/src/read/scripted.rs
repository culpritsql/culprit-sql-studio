//! Supply one held native reader to a test provider. Only its query results cross this boundary.
use super::{NativeRead, NativeStreamRead, Parameter, ReadBatch, ReadError, ReadResult, ReadSession, value_bytes};
use crate::{
    MssqlProvider,
    read::scripted_input::{FakeRead, traced::ReadTrace},
    telemetry::StreamScript,
    value::Rec,
};
use culprit_model::{Environment, Result};
use culprit_mssql_knowledge::row::NativeRow;
use culprit_protocol::{CollectionStop, SourceShutdown, connection::ConnectionSpec};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

enum Reader {
    Query(Box<dyn NativeRead + Sync>),
    Stream(Box<dyn NativeStreamRead + Sync>),
}

impl Reader {
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<Vec<Rec>> {
        match self {
            Self::Query(reader) => reader.query(sql, parameters, limit).await,
            Self::Stream(reader) => reader.query(sql, parameters, limit).await,
        }
    }

    fn as_stream_mut(&mut self) -> Option<&mut (dyn NativeStreamRead + Sync)> {
        match self {
            Self::Query(_) => None,
            Self::Stream(reader) => Some(reader.as_mut()),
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
    let rows =
        replies.into_iter().map(|reply| reply.map(|rows| rows.into_iter().map(Rec::from_native).collect())).collect();
    let reader = FakeRead::new(rows);
    let reader = match generation {
        Some(generation) => reader.with_generation(generation),
        None => reader,
    };
    let (reader, trace) = reader.traced();
    Ok((install_slot(host, port, environment, Slot::single(Reader::Query(Box::new(reader))))?, trace))
}

pub fn scan_provider(host: &str, port: u16, handler: ScanHandler) -> Result<MssqlProvider> {
    install_slot(host, port, Environment::Development, Slot(SlotKind::Scan(handler)))
}

pub fn stream_provider(host: &str, port: u16, script: StreamScript) -> Result<(MssqlProvider, Arc<ReadTrace>)> {
    let native_rows = |rows: Vec<NativeRow>| rows.into_iter().map(Rec::from_native).collect();
    let replies = script.replies.into_iter().map(|reply| reply.map(native_rows)).collect();
    let mut reader = FakeRead::new(replies);
    if let Some(generation) = script.generation {
        reader = reader.with_generation(generation);
    }
    if let Some(at) = script.change_generation_at {
        reader = reader.change_generation_at(at);
    }
    if script.unconfirmed_shutdown {
        reader.shutdown = SourceShutdown::Unconfirmed;
    }
    let batches: VecDeque<ReadResult<ReadBatch>> = script
        .batches
        .into_iter()
        .map(|batch| batch.map(|batch| ReadBatch { rows: native_rows(batch.rows), complete: batch.complete }))
        .collect();
    let (reader, trace) = reader.traced_stream(batches, script.pause_batches);
    Ok((with_stream_reader(host, port, reader)?, trace))
}

pub(crate) fn with_reader(host: &str, port: u16, reader: impl NativeRead + Sync + 'static) -> Result<MssqlProvider> {
    install_reader(host, port, Reader::Query(Box::new(reader)))
}

pub(crate) fn with_stream_reader(
    host: &str,
    port: u16,
    reader: impl NativeStreamRead + Sync + 'static,
) -> Result<MssqlProvider> {
    install_reader(host, port, Reader::Stream(Box::new(reader)))
}

fn install_reader(host: &str, port: u16, reader: Reader) -> Result<MssqlProvider> {
    install_slot(host, port, Environment::Development, Slot::single(reader))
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
    Scan(ScanHandler),
}

pub(crate) struct Slot(SlotKind);

impl Slot {
    fn single(reader: Reader) -> Self {
        Self(SlotKind::Single(Mutex::new(Some(reader))))
    }

    pub(super) fn claim(&self) -> Session {
        let reader = match &self.0 {
            SlotKind::Single(slot) => slot.lock().unwrap().take(),
            SlotKind::Scan(handler) => Some(Reader::Query(Box::new(RoutedRead {
                handler: handler.clone(),
                queries: 0,
                shutdown: SourceShutdown::Quiescent,
            }))),
        };
        Session { reader, pending: false, streaming: None, shutdown: None }
    }
}

struct RoutedRead {
    handler: ScanHandler,
    queries: u32,
    shutdown: SourceShutdown,
}

#[async_trait::async_trait]
impl NativeRead for RoutedRead {
    fn engine(&self) -> culprit_model::ResolvedEngine {
        crate::conn::standalone_owner()
    }

    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, row_limit: usize) -> ReadResult<Vec<Rec>> {
        self.queries += 1;
        let (result, shutdown) = (self.handler)(sql, &parameters, row_limit);
        if shutdown == Some(SourceShutdown::Unconfirmed) {
            self.shutdown = SourceShutdown::Unconfirmed;
        }
        result.map(|rows| rows.into_iter().map(Rec::from_native).collect())
    }

    fn queries(&self) -> u32 {
        self.queries
    }

    fn connection_generation(&self) -> Option<u64> {
        Some(1)
    }

    async fn close(&mut self) -> SourceShutdown {
        self.shutdown
    }
}

pub(super) struct Session {
    reader: Option<Reader>,
    pending: bool,
    streaming: Option<culprit_read::ReadBudget>,
    shutdown: Option<SourceShutdown>,
}

impl Session {
    fn ready(&self) -> ReadResult<()> {
        if self.pending || self.streaming.is_some() {
            return Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        }
        if self.reader.is_none() || self.shutdown.is_some() {
            return Err(ReadError::Stopped(CollectionStop::SourceUnavailable));
        }
        Ok(())
    }

    pub(super) fn pending(&self) -> bool {
        self.pending || self.streaming.is_some()
    }

    pub(super) fn generation(&self) -> Option<u64> {
        if self.shutdown.is_some() {
            return None;
        }
        self.reader.as_ref()?.connection_generation()
    }

    pub(super) async fn close(&mut self) -> SourceShutdown {
        if let Some(reader) = self.reader.as_mut() {
            self.shutdown = Some(reader.close().await);
            self.pending = false;
            self.streaming = None;
        }
        self.shutdown.unwrap_or(SourceShutdown::Quiescent)
    }
}

impl ReadSession {
    pub(super) async fn scripted_query(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        limit: usize,
    ) -> ReadResult<Vec<Rec>> {
        self.script.as_ref().unwrap().ready()?;
        let timeout = self.admit()?;
        let script = self.script.as_mut().unwrap();
        script.pending = true;
        let result = tokio::time::timeout(timeout, script.reader.as_mut().unwrap().query(sql, parameters, limit))
            .await
            .map_err(|_| ReadError::Stopped(CollectionStop::TimedOut))?;
        script.pending = false;
        let rows = result?;
        let mut budget = culprit_read::ReadBudget::new(limit, self.budget.page_bytes as usize);
        for row in &rows {
            budget
                .row_started()
                .and_then(|_| budget.charge_values(value_bytes(row)))
                .map_err(|error| ReadError::Stopped(CollectionStop::from_error(&error)))?;
        }
        Ok(rows)
    }

    pub(super) async fn scripted_begin_stream(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        limit: usize,
    ) -> ReadResult<()> {
        self.script.as_ref().unwrap().ready()?;
        if !matches!(self.script.as_ref().unwrap().reader, Some(Reader::Stream(_))) {
            return Err(ReadError::Stopped(CollectionStop::SourceUnavailable));
        }
        let timeout = self.admit()?;
        let total_bytes = self.budget.total_bytes as usize;
        let script = self.script.as_mut().unwrap();
        script.pending = true;
        let stream = script
            .reader
            .as_mut()
            .and_then(Reader::as_stream_mut)
            .ok_or(ReadError::Stopped(CollectionStop::SourceUnavailable))?;
        let result = tokio::time::timeout(timeout, stream.begin_stream(sql, parameters, limit))
            .await
            .map_err(|_| ReadError::Stopped(CollectionStop::TimedOut))?;
        script.pending = false;
        result?;
        script.streaming = Some(culprit_read::ReadBudget::new(limit, total_bytes));
        Ok(())
    }

    pub(super) async fn scripted_next_batch(&mut self) -> ReadResult<ReadBatch> {
        let script = self.script.as_ref().unwrap();
        if script.pending {
            return Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        }
        if script.reader.is_none() || script.shutdown.is_some() {
            return Err(ReadError::Stopped(CollectionStop::SourceUnavailable));
        }
        if script.streaming.is_none() {
            return Err(ReadError::Stopped(CollectionStop::InvalidPage));
        }
        let timeout = self.remaining_statement_time()?;
        let script = self.script.as_mut().unwrap();
        script.pending = true;
        let stream = script
            .reader
            .as_mut()
            .and_then(Reader::as_stream_mut)
            .ok_or(ReadError::Stopped(CollectionStop::SourceUnavailable))?;
        let result = tokio::time::timeout(timeout, stream.next_batch())
            .await
            .map_err(|_| ReadError::Stopped(CollectionStop::TimedOut))?;
        script.pending = false;
        let batch = match result {
            Ok(batch) => batch,
            Err(error) => {
                script.streaming = None;
                return Err(error);
            }
        };
        let budget = script.streaming.as_mut().unwrap();
        for row in &batch.rows {
            if let Err(error) = budget.row_started().and_then(|_| budget.charge_values(value_bytes(row))) {
                script.streaming = None;
                return Err(ReadError::Stopped(CollectionStop::from_error(&error)));
            }
        }
        if batch.complete {
            script.streaming = None;
        }
        Ok(batch)
    }
}

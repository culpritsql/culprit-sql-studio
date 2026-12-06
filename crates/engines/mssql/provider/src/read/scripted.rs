//! Supply held native readers to a test provider. Only query results and shutdown status cross this boundary.
use super::{NativeRead, Parameter, ReadBatch, ReadError, ReadResult, ReadSession, value_bytes};
use crate::{
    MssqlProvider,
    read::scripted_input::{FakeRead, traced::ReadTrace},
    value::Rec,
};
use culprit_model::{Environment, Result};
use culprit_mssql_knowledge::row::NativeRow;
use culprit_protocol::{CollectionStop, SourceShutdown, connection::ConnectionSpec};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

type Reader = Box<dyn NativeRead + Sync>;
type NativeBatch = std::result::Result<culprit_read::ReadBatch<NativeRow>, ReadError>;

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
    let (reader, trace) = traced_reader(generation, replies);
    let slot = Slot::Single(Mutex::new(Some(SingleSlot {
        reader: Box::new(reader),
        batches: VecDeque::new(),
        trace: Some(trace.clone()),
    })));
    Ok((with_slot(host, port, environment, slot)?, trace))
}

pub fn streaming_provider(
    host: &str,
    port: u16,
    generation: Option<u64>,
    replies: Vec<std::result::Result<Vec<NativeRow>, ReadError>>,
    batches: Vec<NativeBatch>,
) -> Result<(MssqlProvider, Arc<ReadTrace>)> {
    let (reader, trace) = traced_reader(generation, replies);
    let batches = batches
        .into_iter()
        .map(|batch| {
            batch.map(|batch| ReadBatch {
                rows: batch.rows.into_iter().map(Rec::from_native).collect(),
                complete: batch.complete,
            })
        })
        .collect();
    let slot =
        Slot::Single(Mutex::new(Some(SingleSlot { reader: Box::new(reader), batches, trace: Some(trace.clone()) })));
    Ok((with_slot(host, port, Environment::Development, slot)?, trace))
}

pub fn scan_provider(host: &str, port: u16, handler: ScanHandler) -> Result<MssqlProvider> {
    with_slot(host, port, Environment::Development, Slot::Scan(handler))
}

fn traced_reader(
    generation: Option<u64>,
    replies: Vec<std::result::Result<Vec<NativeRow>, ReadError>>,
) -> (crate::read::scripted_input::traced::TracedRead, Arc<ReadTrace>) {
    let rows =
        replies.into_iter().map(|reply| reply.map(|rows| rows.into_iter().map(Rec::from_native).collect())).collect();
    let reader = FakeRead::new(rows);
    let reader = match generation {
        Some(generation) => reader.with_generation(generation),
        None => reader,
    };
    reader.traced()
}

pub(crate) fn with_reader(host: &str, port: u16, reader: impl NativeRead + Sync + 'static) -> Result<MssqlProvider> {
    with_slot(
        host,
        port,
        Environment::Development,
        Slot::Single(Mutex::new(Some(SingleSlot { reader: Box::new(reader), batches: VecDeque::new(), trace: None }))),
    )
}

fn with_slot(host: &str, port: u16, environment: Environment, slot: Slot) -> Result<MssqlProvider> {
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

pub(crate) struct SingleSlot {
    reader: Reader,
    batches: VecDeque<ReadResult<ReadBatch>>,
    trace: Option<Arc<ReadTrace>>,
}

pub(crate) enum Slot {
    Single(Mutex<Option<SingleSlot>>),
    Scan(ScanHandler),
}

impl Slot {
    pub(super) fn claim(&self) -> Session {
        match self {
            Self::Single(slot) => match slot.lock().unwrap().take() {
                Some(single) => Session {
                    reader: Some(single.reader),
                    batches: single.batches,
                    trace: single.trace,
                    stream_limit: None,
                    pending: false,
                    shutdown: None,
                },
                None => Session {
                    reader: None,
                    batches: VecDeque::new(),
                    trace: None,
                    stream_limit: None,
                    pending: false,
                    shutdown: None,
                },
            },
            Self::Scan(handler) => Session {
                reader: Some(Box::new(RoutedRead {
                    handler: handler.clone(),
                    queries: 0,
                    shutdown: SourceShutdown::Quiescent,
                })),
                batches: VecDeque::new(),
                trace: None,
                stream_limit: None,
                pending: false,
                shutdown: None,
            },
        }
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
    batches: VecDeque<ReadResult<ReadBatch>>,
    trace: Option<Arc<ReadTrace>>,
    stream_limit: Option<usize>,
    pending: bool,
    shutdown: Option<SourceShutdown>,
}

impl Session {
    fn ready(&self) -> ReadResult<()> {
        if self.pending {
            return Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        }
        if self.reader.is_none() || self.shutdown.is_some() {
            return Err(ReadError::Stopped(CollectionStop::SourceUnavailable));
        }
        Ok(())
    }

    pub(super) fn pending(&self) -> bool {
        self.pending
    }

    pub(super) fn generation(&self) -> Option<u64> {
        if self.shutdown.is_some() {
            return None;
        }
        self.reader.as_ref()?.connection_generation()
    }

    pub(super) async fn close(&mut self) -> SourceShutdown {
        self.stream_limit = None;
        if let Some(reader) = self.reader.as_mut() {
            self.shutdown = Some(reader.close().await);
            self.pending = false;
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

    pub(super) fn scripted_begin_stream(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        limit: usize,
    ) -> ReadResult<()> {
        let script = self.script.as_ref().unwrap();
        script.ready()?;
        if script.stream_limit.is_some() {
            return Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        }
        let _timeout = self.admit()?;
        let script = self.script.as_mut().unwrap();
        if let Some(trace) = &script.trace {
            trace.begin_stream(sql, &parameters, limit);
        }
        script.stream_limit = Some(limit);
        Ok(())
    }

    pub(super) fn scripted_next_batch(&mut self) -> ReadResult<ReadBatch> {
        let script = self.script.as_ref().unwrap();
        script.ready()?;
        let Some(limit) = script.stream_limit else {
            return Err(ReadError::Stopped(CollectionStop::InvalidPage));
        };
        let next = self
            .script
            .as_mut()
            .unwrap()
            .batches
            .pop_front()
            .unwrap_or_else(|| Ok(ReadBatch { rows: Vec::new(), complete: true }));
        let batch = match next {
            Ok(batch) => {
                if batch.complete {
                    self.script.as_mut().unwrap().stream_limit = None;
                }
                batch
            }
            Err(error) => {
                self.script.as_mut().unwrap().stream_limit = None;
                return Err(error);
            }
        };
        let mut budget = culprit_read::ReadBudget::new(limit, self.budget.page_bytes as usize);
        for row in &batch.rows {
            budget
                .row_started()
                .and_then(|_| budget.charge_values(value_bytes(row)))
                .map_err(|error| ReadError::Stopped(CollectionStop::from_error(&error)))?;
        }
        Ok(batch)
    }
}

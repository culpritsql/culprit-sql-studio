//! Supply one held native reader to a test provider. Only its query results cross this boundary.
use super::{NativeRead, NativeStreamRead, Parameter, ReadBatch, ReadError, ReadResult, ReadSession, value_bytes};
use crate::{
    MssqlProvider,
    read::scripted_input::{FakeRead, traced::ReadTrace},
    value::Rec,
};
use culprit_model::Result;
use culprit_mssql_knowledge::row::NativeRow;
use culprit_protocol::{CollectionStop, SourceShutdown, connection::ConnectionSpec};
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

pub fn provider(
    host: &str,
    port: u16,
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
    Ok((with_reader(host, port, reader)?, trace))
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
    let mut provider = MssqlProvider::new(&ConnectionSpec {
        engine: Some(culprit_mssql_knowledge::ID),
        host: host.into(),
        port: Some(port),
        user: Some("script".into()),
        ..Default::default()
    })?;
    let pool = Arc::get_mut(&mut provider.pool).expect("a new provider uniquely owns its native pool");
    pool.script = Some(Slot(Mutex::new(Some(reader))));
    Ok(provider)
}

pub(crate) struct Slot(Mutex<Option<Reader>>);

impl Slot {
    pub(super) fn claim(&self) -> Session {
        Session { reader: self.0.lock().unwrap().take(), pending: false, shutdown: None, stream_budget: None }
    }
}

pub(super) struct Session {
    reader: Option<Reader>,
    pending: bool,
    shutdown: Option<SourceShutdown>,
    stream_budget: Option<culprit_read::ReadBudget>,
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
        self.stream_budget = None;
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

    pub(super) async fn scripted_begin_stream(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        row_limit: usize,
    ) -> ReadResult<()> {
        let script = self.script.as_ref().unwrap();
        script.ready()?;
        if script.stream_budget.is_some() {
            return Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        }
        let timeout = self.admit()?;
        let script = self.script.as_mut().unwrap();
        let Reader::Stream(reader) = script.reader.as_mut().unwrap() else {
            return Err(ReadError::Stopped(CollectionStop::InvalidPage));
        };
        script.pending = true;
        let result = tokio::time::timeout(timeout, reader.begin_stream(sql, parameters, row_limit))
            .await
            .map_err(|_| ReadError::Stopped(CollectionStop::TimedOut))?;
        script.pending = false;
        result?;
        script.stream_budget = Some(culprit_read::ReadBudget::new(row_limit, self.budget.total_bytes as usize));
        Ok(())
    }

    pub(super) async fn scripted_next_batch(&mut self) -> ReadResult<ReadBatch> {
        let script = self.script.as_ref().unwrap();
        script.ready()?;
        if script.stream_budget.is_none() {
            return Err(ReadError::Stopped(CollectionStop::InvalidPage));
        }
        let timeout = self.remaining_statement_time()?;
        let script = self.script.as_mut().unwrap();
        let Reader::Stream(reader) = script.reader.as_mut().unwrap() else {
            return Err(ReadError::Stopped(CollectionStop::InvalidPage));
        };
        script.pending = true;
        let result = tokio::time::timeout(timeout, reader.next_batch())
            .await
            .map_err(|_| ReadError::Stopped(CollectionStop::TimedOut))?;
        script.pending = false;
        let batch = result?;
        let mut page_budget = culprit_read::ReadBudget::new(usize::MAX, self.budget.page_bytes as usize);
        let total_budget = script.stream_budget.as_mut().unwrap();
        for row in &batch.rows {
            let bytes = value_bytes(row);
            page_budget
                .row_started()
                .and_then(|_| page_budget.charge_values(bytes))
                .map_err(|error| ReadError::Stopped(CollectionStop::from_error(&error)))?;
            total_budget
                .row_started()
                .and_then(|_| total_budget.charge_values(bytes))
                .map_err(|error| ReadError::Stopped(CollectionStop::from_error(&error)))?;
        }
        if batch.complete {
            script.stream_budget = None;
        }
        Ok(batch)
    }
}

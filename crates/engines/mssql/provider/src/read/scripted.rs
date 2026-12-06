//! Supply one held native reader to a test provider. Only its query results cross this boundary.
use super::{NativeRead, Parameter, ReadError, ReadResult, ReadSession, value_bytes};
use crate::{
    MssqlProvider,
    read::scripted_input::{FakeRead, traced::ReadTrace},
    value::Rec,
};
use culprit_model::Result;
use culprit_mssql_knowledge::row::NativeRow;
use culprit_protocol::{CollectionStop, SourceShutdown, connection::ConnectionSpec};
use std::sync::{Arc, Mutex};

type Reader = Box<dyn NativeRead + Sync>;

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
    let mut provider = MssqlProvider::new(&ConnectionSpec {
        engine: Some(culprit_mssql_knowledge::ID),
        host: host.into(),
        port: Some(port),
        user: Some("script".into()),
        ..Default::default()
    })?;
    let pool = Arc::get_mut(&mut provider.pool).expect("a new provider uniquely owns its native pool");
    pool.script = Some(Slot(Mutex::new(Some(Box::new(reader)))));
    Ok(provider)
}

pub(crate) struct Slot(Mutex<Option<Reader>>);

impl Slot {
    pub(super) fn claim(&self) -> Session {
        Session { reader: self.0.lock().unwrap().take(), pending: false, shutdown: None }
    }
}

pub(super) struct Session {
    reader: Option<Reader>,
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
}

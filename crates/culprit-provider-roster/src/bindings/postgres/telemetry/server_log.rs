//! The server's log goes on where the capture before ended.
use super::*;
use crate::postgres::captures::bind_postgres_server_log;
use culprit_protocol::CollectionSubject;
use culprit_read::FrozenSource;

pub(crate) fn source(driver: &PostgresProvider, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    let CollectionSubject::Shared { .. } = &request.subject else { return Err(invalid()) };
    let reader = driver.read_server_log(request.budget.clone(), None);
    Ok(Box::new(FrozenSource::bind(Box::new(reader), bind_postgres_server_log, request)?))
}

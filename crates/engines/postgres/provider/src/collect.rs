//! A scan shares one deadline across the primary session and up to three
//! independent groups. Each group finishes its own session before returning.
use crate::{
    connect::{COLLECTOR, Connector},
    read::{ApplicationReadScope, ReadSession},
    workload::Planner,
};
use culprit_model::{Environment, Result, snapshot_options::SnapshotOptions};
use culprit_postgres_knowledge::{
    probe::probe,
    reads::{
        PageRead,
        checked::checked_reads,
        snapshot::{Observations, Scan},
    },
    scan::PostgresScan,
};
use culprit_protocol::{SettledSession, declared_reads::CheckedRows};
use std::time::Instant;

pub async fn snapshot(
    connector: &Connector,
    environment: Environment,
    connection: &str,
    options: &SnapshotOptions,
    freshness: &crate::jobs::FreshnessObjectives,
) -> Result<PostgresScan> {
    let scope = ApplicationReadScope::new();
    snapshot_within(connector, environment, connection, options, freshness, scope, checked_reads()).await
}

/// A read that starts too late says so itself. What the others found stays, also when the time of the scan is over.
async fn snapshot_within(
    connector: &Connector,
    environment: Environment,
    connection: &str,
    options: &SnapshotOptions,
    freshness: &crate::jobs::FreshnessObjectives,
    scope: ApplicationReadScope,
    checked: impl Iterator<Item = (PageRead, CheckedRows)>,
) -> Result<PostgresScan> {
    let started = Instant::now();
    let session = || ReadSession::application(connector.clone(), COLLECTOR, scope.clone());
    let mut primary = session();
    // Each step is large. It stays on the heap, because whoever scans has only the stack of a thread.
    let probe = match Box::pin(probe(&mut primary, &connector.host, connector.owner())).await {
        Ok(probe) => probe,
        Err(error) => return Box::pin(primary.finish(Err(error))).await,
    };
    let scan = Scan { connection, environment, host: &connector.host, port: connector.port, started, probe, options };
    let (workload, schema, (server, checked), allocations) = tokio::join!(
        Box::pin(scan.workload(&mut primary, &Planner)),
        Box::pin(async {
            let mut reader = session();
            let reads = scan.catalog(&mut reader).await;
            SettledSession::finish(reader, Ok(reads)).await
        }),
        Box::pin(async {
            let mut reader = session();
            let reads = scan.server(&mut reader).await;
            let server = SettledSession::finish(reader, Ok(reads)).await;
            // Only now, so that a scan never has one session more for them. Where a server or a login allows just enough, the
            // catalog could miss its own otherwise.
            (server, crate::checked::collect(connector, scope.clone(), checked).await)
        }),
        Box::pin(scan.allocations(crate::memory::collect(connector, scope.clone()))),
    );
    let observations = Observations { workload, schema, server, allocations, checked };
    let jobs = Box::pin(crate::jobs::collect(connector, scope, freshness));
    let result = Box::pin(scan.finish(&mut primary, observations, jobs)).await;
    Box::pin(SettledSession::finish(primary, result)).await
}

#[cfg(test)]
mod tests;

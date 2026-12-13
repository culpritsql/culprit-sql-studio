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
    reads::snapshot::{Observations, Scan},
    scan::PostgresScan,
};
use std::time::Instant;

pub async fn snapshot(
    connector: &Connector,
    environment: Environment,
    connection: &str,
    options: &SnapshotOptions,
    freshness: &crate::jobs::FreshnessObjectives,
) -> Result<PostgresScan> {
    let started = Instant::now();
    let scope = ApplicationReadScope::new();
    let session = || ReadSession::application(connector.clone(), COLLECTOR, scope.clone());
    let mut primary = session();
    let probe = match probe(&mut primary, &connector.host, connector.owner()).await {
        Ok(probe) => probe,
        Err(error) => return primary.finish(Err(error)).await,
    };
    let scan = Scan { connection, environment, host: &connector.host, port: connector.port, started, probe, options };
    let (workload, schema, server, allocations) = tokio::join!(
        scan.workload(&mut primary, &Planner),
        async {
            let mut reader = session();
            let reads = scan.catalog(&mut reader).await;
            reader.finish(Ok(reads)).await
        },
        async {
            let mut reader = session();
            let reads = scan.server(&mut reader).await;
            reader.finish(Ok(reads)).await
        },
        scan.allocations(crate::memory::collect(connector, scope.clone())),
    );
    let observations = Observations { workload, schema, server, allocations };
    let jobs = crate::jobs::collect(connector, scope, freshness);
    let result = scan.finish(&mut primary, observations, jobs).await;
    primary.finish(result).await
}

//! One nonce-owned PostgreSQL fixture actor/deadline owner, reused by provider and Engine native acceptance.
//! This explicit test feature is absent from ordinary provider/desktop/MCP dependency graphs.
pub mod actor;
pub mod case;
mod commit_pipeline;
mod counted_work;
pub mod inspection;
pub use commit_pipeline::{COMMIT_INTERVENTION_ROWS, CommitPipelineFixture};
pub use counted_work::CountedWorkFixture;
mod maintenance;
mod output_consumer;
pub use output_consumer::OutputConsumerFixture;
mod readable_secondary;
mod row_wait;
pub mod troubles;
mod txmeta_interventions;
#[cfg(debug_assertions)]
pub fn parsed_tls_mode(spec: &ConnectionSpec) -> culprit_model::Result<&'static str> {
    culprit_pgwire_host::connect::parsed_tls_mode(spec, &culprit_postgres_portable::PROFILE)
}

#[cfg(debug_assertions)]
pub fn parsed_tls_uses_configured_ca(spec: &ConnectionSpec) -> culprit_model::Result<bool> {
    culprit_pgwire_host::connect::parsed_tls_uses_configured_ca(spec, &culprit_postgres_portable::PROFILE)
}

#[cfg(debug_assertions)]
pub fn parsed_tls_verification(spec: &ConnectionSpec) -> culprit_model::Result<(bool, bool, bool)> {
    culprit_pgwire_host::connect::parsed_tls_verification(spec, &culprit_postgres_portable::PROFILE)
}

use crate::read::{NativeRead, QueryRead, ReadSession};
use actor::Actor;
use culprit_protocol::text_query::MeteredQuery as _;
use culprit_protocol::{CollectionBudget, SourceShutdown, connection::ConnectionSpec};
pub use maintenance::{
    AutomaticCase, MaintenanceFixture, RelationQueueCase, RelationQueueRole, TransactionMetadataRole,
};
pub use readable_secondary::ReadableSecondaryFixture;
pub use row_wait::{RowWaitFixture, Watcher};
use tokio_util::sync::CancellationToken;
pub use txmeta_interventions::{
    MULTIXACT_ROWS, TXMETA_FOCUS_APP, TXMETA_OVERFLOW_APP, TXMETA_RETAINER_APP, TransactionMetadataInterventionFixture,
};

/// One statement through the collector's own reader, which writes its session down first.
pub async fn read(
    provider: &crate::PostgresProvider,
    sql: &str,
    budget: CollectionBudget,
) -> culprit_model::Result<()> {
    let mut reader = ReadSession::new(provider.connector.clone(), budget);
    let result = reader.query(sql, 100_000).await.map(drop);
    culprit_protocol::confirm_shutdown(reader.close().await, result)
}

pub fn connection_spec() -> ConnectionSpec {
    let database = std::env::var("CULPRIT_PREVIEW_PG_DATABASE").unwrap();
    assert!(matches!(database.as_str(), "culprit_smoke" | "culprit_timescale"));
    ConnectionSpec {
        engine: Some(culprit_postgres_knowledge::ID),
        host: "127.0.0.1".into(),
        port: Some(std::env::var("CULPRIT_PREVIEW_PG_PORT").unwrap().parse().unwrap()),
        database: Some(database),
        user: Some("postgres".into()),
        password: Some(std::env::var("CULPRIT_PREVIEW_PG_PASSWORD").unwrap().into()),
        options: [("sslmode".into(), "disable".into())].into(),
        ..Default::default()
    }
}
/// How long the server itself says that a session has waited for a lock. A wait that began a moment ago has no time yet.
const LOCK_WAITED_MS: &str =
    "SELECT floor(extract(epoch FROM pg_catalog.clock_timestamp()-min(waitstart))*1000)::bigint
 FROM pg_catalog.pg_locks WHERE pid=$1 AND NOT granted";

/// A session of an application of its own.
async fn session(as_who: &ConnectionSpec, application: &str, cancellation: &CancellationToken) -> Actor {
    let roster = crate::DRIVER.roster();
    let engine = roster.require(&culprit_postgres_knowledge::ID).unwrap();
    let connector = crate::wire::connector(as_who, engine).unwrap();
    let marker = format!("culprit_owned_{}", owner());
    let database = as_who.database.as_ref().unwrap();
    Box::pin(Actor::open(&connector, database, &marker, application, cancellation)).await.unwrap()
}

pub fn owner() -> String {
    let owner = std::env::var("CULPRIT_SMOKE_OWNER").expect("explicit owned fixture nonce");
    assert!(owner.len() == 24 && owner.bytes().all(|value| value.is_ascii_hexdigit() && !value.is_ascii_uppercase()));
    owner
}

pub async fn specification(database: &str, budget: CollectionBudget) -> ConnectionSpec {
    let roster = crate::DRIVER.roster();
    let engine = roster.require(&culprit_postgres_knowledge::ID).unwrap();
    let specification = connection_spec();
    assert_eq!(specification.database.as_deref(), Some(database));
    assert!(specification.port.is_some_and(|port| port >= 1024 && port != 5432));
    let owner = owner();
    let mut reader = ReadSession::new(crate::wire::connector(&specification, engine).unwrap(), budget);
    let result = reader
        .query("SELECT current_database() AS database,pg_catalog.current_setting('cluster_name') AS marker", 1)
        .await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let rows = result.expect("bounded owned fixture admission");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].text("database").as_deref(), Some(database));
    // Existing supervisor-owned PostgreSQL and Timescale fixtures share this native startup marker.
    assert_eq!(rows[0].text("marker"), Some(format!("culprit_owned_{owner}")));
    let metrics = reader.metrics().unwrap();
    assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
    assert_eq!(metrics.active_tasks, 0);
    assert_eq!(metrics.untracked_tasks, 0);
    assert_eq!(metrics.templates.iter().map(|template| template.completed_tasks).sum::<u32>(), reader.queries());
    assert_eq!(reader.queries(), 2, "one native session setup and one nonce ownership SELECT");
    specification
}

/// Receipt output is fixture-only and contains no connection specification, password or raw SQL.
pub fn write_automatic_receipt(case: &str, name: &str, value: &serde_json::Value) -> std::io::Result<()> {
    assert!(name.ends_with(".json") && !name.contains('/') && !name.contains('\\'));
    let directory = automatic_directory(case)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(directory.join(name))?;
    use std::io::Write;
    file.write_all(&serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?)?;
    file.sync_all()
}

pub fn automatic_directory(case: &str) -> std::io::Result<std::path::PathBuf> {
    assert!(matches!(
        case,
        "builtin-safety"
            | "builtin-recovery"
            | "relation-queue-small"
            | "relation-queue-medium"
            | "relation-queue-parallel"
            | "transaction-metadata"
            | "readable-secondary"
            | "readable-secondary-endpoint"
            | "standby-error-interval"
            | "output-consumer"
            | "commit-pipeline"
            | "counted-work"
            | "row-wait-ended"
            | "row-wait-hidden-holder"
            | "row-wait-running-holder"
    ));
    let root = std::path::PathBuf::from(std::env::var("CULPRIT_NATIVE_SAFETY_RECEIPT_DIR").map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "explicit private native safety receipt directory required")
    })?);
    let directory = root.join(case);
    std::fs::create_dir_all(&directory)?;
    Ok(directory)
}
pub use culprit_postgres_knowledge::fixtures::{
    blocking_rows, cache_rows, job_rows, replication_rows, scripted, statement_rows,
};

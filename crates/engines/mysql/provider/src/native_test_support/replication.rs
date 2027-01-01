//! Test-only proof that the original native cluster context belongs to the owned server.
use crate::{
    connect::{Connector, Scope},
    native::{galera, group_replication, instance, metadata, replication},
    read::{QueryRead, ReadSession},
    rows::Rec,
};
use culprit_model::{Result, SharedResourceIdentity};
use culprit_mysql_knowledge::{galera::MariadbGaleraMetadata, group_replication::MysqlGroupReplicationMetadata};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown, connection::ConnectionSpec};
use std::sync::Arc;

pub struct ClusterWitness<M> {
    pub member: SharedResourceIdentity,
    pub metadata: M,
    pub capture_budget: CollectionBudget,
}

fn reader(specification: &ConnectionSpec, max_queries: u32) -> Result<(Arc<Connector>, ReadSession)> {
    let connector = Arc::new(Connector::new(specification)?);
    let budget =
        CollectionBudget { max_queries, statement_timeout_ms: 1000, total_timeout_ms: 5000, ..Default::default() };
    Ok((connector.clone(), ReadSession::new(connector, budget, Scope::Server)))
}

fn validate(
    native: &metadata::ConnectionContext,
    instance: &instance::Identity,
    owner: &str,
    exact_mysql_hostname: bool,
) -> Result<()> {
    let eligible =
        owner.len() == 24 && owner.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    let host_matches = if exact_mysql_hostname {
        native.server_name == format!("culprit-smoke-mysql-{owner}")
    } else {
        native.server_name.starts_with("culprit-smoke-") && native.server_name.ends_with(&format!("-{owner}"))
    };
    if !eligible
        || !host_matches
        || native.database_name != "culprit_smoke"
        || native.connection_id != instance.connection_id
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}

pub async fn galera_witness(
    specification: &ConnectionSpec,
    owner: &str,
) -> Result<ClusterWitness<MariadbGaleraMetadata>> {
    let (connector, mut reader) = reader(specification, 12)?;
    let result = Box::pin(async {
        let native = metadata::connection_context(&mut reader, connector.target()).await?;
        let context = galera::context(&mut reader).await?;
        validate(&native, &context.instance, owner, true)?;
        Ok(ClusterWitness {
            member: context.instance.resource,
            metadata: context.metadata,
            capture_budget: culprit_mysql_knowledge::reads::capture::galera::budget(),
        })
    })
    .await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.query_count(), 12);
    result
}

pub async fn group_replication_witness(
    specification: &ConnectionSpec,
    owner: &str,
) -> Result<ClusterWitness<MysqlGroupReplicationMetadata>> {
    let (connector, mut reader) = reader(specification, 13)?;
    let result = async {
        let native = metadata::connection_context(&mut reader, connector.target()).await?;
        let (context, _) = group_replication::context(&mut reader).await?;
        validate(&native, &context.instance, owner, false)?;
        Ok(ClusterWitness {
            member: context.instance.resource,
            metadata: context.metadata,
            capture_budget: CollectionBudget {
                page_rows: 1,
                ..culprit_mysql_knowledge::reads::capture::group_replication::budget()
            },
        })
    }
    .await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert!(reader.query_count() <= 13);
    result
}

pub struct ServerWitness {
    pub flavor: culprit_mysql_knowledge::reads::Flavor,
    pub version: String,
    pub performance_schema: bool,
}

pub async fn channel_fixture_witness(
    specification: &ConnectionSpec,
    owner: &str,
    budget: &CollectionBudget,
) -> Result<ServerWitness> {
    let connector = Arc::new(Connector::new(specification)?);
    let mut reader = ReadSession::new(connector.clone(), budget.clone(), Scope::Server);
    let context = metadata::connection_context(&mut reader, connector.target()).await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent, "fixture guard read must settle");
    let context = context?;
    if !context.server_name.starts_with("culprit-smoke-")
        || !context.server_name.ends_with(&format!("-{owner}"))
        || context.database_name != "culprit_smoke"
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(ServerWitness {
        flavor: context.flavor,
        version: context.version,
        performance_schema: context.performance_schema,
    })
}

pub struct ShowWitness {
    pub rows: Result<Vec<culprit_model::native_counters::NativeCounterSet>>,
    pub native: Vec<NativeFields>,
    pub metrics: Option<culprit_protocol::read_metrics::ClientReadMetrics>,
}

/// A held reader observes the existing SHOW, with no second query for the raw oracle fields.
pub async fn witnessed_show(
    specification: &ConnectionSpec,
    budget: &CollectionBudget,
    server: &ServerWitness,
    observe_raw: bool,
) -> Result<ShowWitness> {
    let connector = Arc::new(Connector::new(specification)?);
    let mut reader = ReadSession::new(connector.clone(), budget.clone(), Scope::Server);
    let (rows, native) = if observe_raw {
        let context = metadata::read(&mut reader, connector.target(), None).await;
        match context {
            Ok(context) => {
                assert!(context.hidden_sessions().is_some(), "minimal monitored scope");
                let mut observed = ShowRows { reader: &mut reader, native: vec![] };
                let rows =
                    replication::read(&mut observed, context.connection.flavor, &context.connection.version).await;
                (rows, observed.native)
            }
            Err(error) => (Err(error), Vec::new()),
        }
    } else {
        (replication::read(&mut reader, server.flavor, &server.version).await, Vec::new())
    };
    let metrics = reader.read_metrics();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    Ok(ShowWitness { rows, native, metrics })
}

/// The moving fixture authenticates the monitored replica independently of its held source write.
pub async fn moving_replica_identity(
    specification: &ConnectionSpec,
    budget: &CollectionBudget,
) -> Result<(String, u64, String, String)> {
    let connector = Arc::new(Connector::new(specification)?);
    let mut reader = ReadSession::new(connector, budget.clone(), Scope::Server);
    let rows = reader.read(
        "SELECT @@hostname AS hostname,@@GLOBAL.server_id AS server_id,@@GLOBAL.server_uuid AS server_uuid,VERSION() AS version",
        vec![], 1,
    ).await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let rows = rows?;
    let [row] = rows.as_slice() else { return Err(crate::native::invalid()) };
    Ok((
        crate::native::text(row, "hostname")?,
        crate::native::integer(row, "server_id")?,
        crate::native::text(row, "server_uuid")?,
        crate::native::text(row, "version")?,
    ))
}
/// Observes the exact existing SHOW result in memory; it adds no native query or independent decoder.
struct ShowRows<'a> {
    reader: &'a mut ReadSession,
    native: Vec<NativeFields>,
}

pub struct NativeFields {
    pub counters: [Option<u64>; 3],
    pub error_clocks: [NativeClock; 2],
}

pub struct NativeClock {
    pub present: bool,
    pub value: Option<String>,
}

impl NativeClock {
    fn read(row: &Rec, field: &str) -> Result<Self> {
        let present = row.has_column(field);
        Ok(Self { present, value: if present { row.native_text(field)? } else { None } })
    }
}

impl QueryRead for ShowRows<'_> {
    fn connection_generation(&self) -> Option<u64> {
        self.reader.connection_generation()
    }
    async fn read(&mut self, sql: &str, parameters: Vec<crate::rows::Value>, row_limit: usize) -> Result<Vec<Rec>> {
        let rows = self.reader.read(sql, parameters, row_limit).await?;
        self.native = rows
            .iter()
            .map(|row| {
                let lag = if row.has_column("seconds_behind_source") {
                    "seconds_behind_source"
                } else {
                    "seconds_behind_master"
                };
                Ok(NativeFields {
                    counters: [row.unsigned(lag)?, row.unsigned("sql_remaining_delay")?, row.unsigned("sql_delay")?],
                    error_clocks: [
                        NativeClock::read(row, "last_io_error_timestamp")?,
                        NativeClock::read(row, "last_sql_error_timestamp")?,
                    ],
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(rows)
    }

    async fn explain(&mut self, _: &str) -> Result<Option<Rec>> {
        panic!("replication conformance must not dispatch EXPLAIN")
    }
    fn queries_left(&self) -> u32 {
        self.reader.queries_left()
    }
    async fn until_innodb_looks_again(&mut self) -> Result<bool> {
        self.reader.until_innodb_looks_again().await
    }
}

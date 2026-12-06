//! Test-only proof that the original native cluster context belongs to the owned server.
use crate::{
    connect::{Connector, Scope},
    native::{galera, group_replication, instance, metadata},
    read::ReadSession,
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
        let native = metadata::connection_context(&mut reader, &connector).await?;
        let context = galera::context(&mut reader).await?;
        validate(&native, &context.instance, owner, true)?;
        Ok(ClusterWitness {
            member: context.instance.resource,
            metadata: context.metadata,
            capture_budget: crate::galera::budget(),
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
        let native = metadata::connection_context(&mut reader, &connector).await?;
        let (context, _) = group_replication::context(&mut reader).await?;
        validate(&native, &context.instance, owner, false)?;
        Ok(ClusterWitness {
            member: context.instance.resource,
            metadata: context.metadata,
            capture_budget: CollectionBudget { page_rows: 1, ..crate::group_replication::budget() },
        })
    }
    .await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert!(reader.query_count() <= 13);
    result
}

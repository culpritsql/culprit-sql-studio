use culprit_model::{Error, Result, t};
#[cfg(any(test, feature = "native-test-support"))]
use tokio_postgres::Client;
#[cfg(test)]
mod tests;

pub(crate) use culprit_yugabyte_knowledge::activity::node_id;
pub use culprit_yugabyte_knowledge::probe::Probe;
#[cfg(feature = "native-test-support")]
pub use culprit_yugabyte_knowledge::probe::timestamp;

pub(crate) fn server(probe: &Probe) -> culprit_model::ServerInfo {
    probe.server_with_product(format!(
        "YugabyteDB {} (YSQL PostgreSQL {}.{})",
        probe.version,
        probe.compatibility / 10000,
        probe.compatibility % 10000,
    ))
}

pub(crate) async fn require_all_stats_from(reader: &mut impl culprit_pgwire_host::QueryRead) -> Result<()> {
    if crate::read::query_one(reader, &culprit_yugabyte_knowledge::probe::require_all_stats_sql())
        .await?
        .is_some_and(|r| r.flag("allowed"))
    {
        Ok(())
    } else {
        Err(Error::new(
            culprit_model::ErrorCode::PermissionDenied,
            t!("provider.yugabyte.error.privilege_changed_history"),
        ))
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub async fn read(client: &Client) -> Result<Probe> {
    read_from(&mut &*client).await
}

async fn one(reader: &mut impl culprit_pgwire_host::QueryRead, sql: &str) -> Result<culprit_pgwire::rows::Row> {
    let mut rows = reader.query(sql, 2).await?;
    if rows.len() != 1 {
        return Err(Error::invalid(t!("provider.yugabyte.error.no_identity")));
    }
    Ok(rows.remove(0))
}

pub(crate) async fn read_from(reader: &mut impl culprit_pgwire_host::QueryRead) -> Result<Probe> {
    let row = one(reader, &culprit_yugabyte_knowledge::probe::probe_sql()).await?;
    // Validate the mandatory probe fields before issuing the optional local-node read.
    let _ = culprit_yugabyte_knowledge::probe::decode_probe(&row, None)?;
    let node = match one(reader, culprit_yugabyte_knowledge::probe::LOCAL_NODE_SQL).await {
        Ok(row) => culprit_yugabyte_knowledge::probe::decode_local_node(&row),
        Err(error)
            if error.detail.is_none()
                && matches!(
                    error.code,
                    culprit_model::ErrorCode::PermissionDenied | culprit_model::ErrorCode::Unsupported
                ) =>
        {
            None
        }
        Err(error) => return Err(error),
    };
    culprit_yugabyte_knowledge::probe::decode_probe(&row, node)
}

use culprit_model::{Error, Result, t};
#[cfg(test)]
mod tests;

pub use crate::activity::node_id;
pub use crate::probe::Probe;

pub fn server(probe: &Probe) -> culprit_model::ServerInfo {
    probe.server()
}

/// A virtual index must be created and removed in a dedicated backend.
pub async fn require_virtual_index_session(reader: &mut impl culprit_protocol::text_query::QueryRead) -> Result<()> {
    let backend = culprit_protocol::text_query::query_one(reader, crate::probe::BACKEND_TYPE_SQL).await?;
    if !crate::probe::decode_is_client_backend(backend.as_ref()) {
        return Err(Error::new(
            culprit_model::ErrorCode::Unsupported,
            t!("provider.yugabyte.error.pooled_virtual_indexes"),
        )
        .with_hint(t!("provider.yugabyte.error.pooled_virtual_indexes_hint")));
    }
    Ok(())
}

pub async fn server_info(
    reader: &mut impl culprit_protocol::text_query::QueryRead,
) -> Result<culprit_model::ServerInfo> {
    read_from(reader).await.map(|probe| server(&probe))
}

pub async fn require_all_stats_from(reader: &mut impl culprit_protocol::text_query::QueryRead) -> Result<()> {
    if culprit_protocol::text_query::query_one(reader, &crate::probe::require_all_stats_sql())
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

async fn one(
    reader: &mut impl culprit_protocol::text_query::QueryRead,
    sql: &str,
) -> Result<culprit_protocol::text_query::Row> {
    let mut rows = reader.query(sql, 2).await?;
    if rows.len() != 1 {
        return Err(Error::invalid(t!("provider.yugabyte.error.no_identity")));
    }
    Ok(rows.remove(0))
}

pub async fn read_from(reader: &mut impl culprit_protocol::text_query::QueryRead) -> Result<Probe> {
    let row = one(reader, &crate::probe::probe_sql()).await?;
    // Validate the mandatory probe fields before issuing the optional local-node read.
    let server = crate::probe::decode_probe(&row, None)?;
    let node = match one(reader, &server.own_node().sql()).await {
        Ok(row) => crate::probe::decode_local_node(&row),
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
    crate::probe::decode_probe(&row, node)
}

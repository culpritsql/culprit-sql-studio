use crate::client::{Client, invalid_response};
use culprit_clickhouse_knowledge::reads::IDENTITY_SQL;
use culprit_core::{Result, ServerInfo, engine_ids};

pub(crate) use culprit_clickhouse_knowledge::reads::{Identity, instant, parameter};

pub(crate) async fn read(client: &Client) -> Result<Identity> {
    let mut rows: Vec<Identity> = client.rows(IDENTITY_SQL, vec![]).await?;
    if rows.len() != 1 {
        return Err(invalid_response());
    }
    let owner = rows.pop().ok_or_else(invalid_response)?;
    client.remember_version(&owner.version);
    Ok(owner)
}

pub(crate) fn server(owner: &Identity) -> ServerInfo {
    ServerInfo {
        engine: engine_ids::CLICKHOUSE,
        product: "ClickHouse".into(),
        version: owner.version.clone(),
        edition: None,
        cloud: None,
        platform: None,
        database: owner.database.clone(),
        database_size_bytes: None,
        started_at: None,
        read_only_session: true,
        capabilities: vec![],
        missing: vec![],
    }
}

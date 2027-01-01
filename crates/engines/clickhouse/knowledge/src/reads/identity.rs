use super::{IDENTITY_SQL, Identity, SERVER_VERSION_SQL, Session, invalid_response};
use culprit_model::{Result, ServerInfo};
use serde::Deserialize;

#[derive(Deserialize)]
struct ServerVersionRow {
    version: String,
}

impl Identity {
    pub async fn observed_node(session: &impl Session) -> Result<(culprit_model::SharedResourceIdentity, String)> {
        let owner = Self::read(session).await?;
        Ok((owner.node_identity(), super::instant(owner.clock()?)))
    }

    pub async fn read(client: &impl Session) -> Result<Self> {
        let mut rows: Vec<Identity> = client.rows(IDENTITY_SQL, vec![]).await?;
        if rows.len() != 1 {
            return Err(invalid_response());
        }
        let owner = rows.pop().ok_or_else(invalid_response)?;
        client.remember_version(&owner.version);
        Ok(owner)
    }

    pub fn server(&self) -> ServerInfo {
        ServerInfo {
            engine: culprit_clickhouse_portable::ID,
            product: "ClickHouse".into(),
            version: self.version.clone(),
            edition: None,
            cloud: None,
            platform: None,
            database: self.database.clone(),
            database_size_bytes: None,
            started_at: None,
            read_only_session: true,
            capabilities: vec![],
            missing: vec![],
        }
    }
}

pub async fn server_version(session: &impl Session) -> Result<String> {
    let rows = session.rows::<ServerVersionRow>(SERVER_VERSION_SQL, vec![]).await?;
    let [owner] = rows.as_slice() else { return Err(invalid_response()) };
    session.remember_version(&owner.version);
    Ok(owner.version.clone())
}

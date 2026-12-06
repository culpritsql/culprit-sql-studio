//! Native hosting identity shared by explicit instance readers. A route alias never establishes resource ownership.
use super::one;
use crate::{connect::Flavor, read::QueryRead, rows::Rec};
use culprit_model::{Result, SharedResourceIdentity};
pub(crate) use culprit_mysql_knowledge::instance::{configuration_query, resource};
pub(crate) use culprit_mysql_knowledge::reads::member_expression;

pub(crate) struct Platform {
    pub version: String,
    pub flavor: Flavor,
    pub performance_schema: bool,
    pub observed_at: String,
    connection_id: u64,
    login: String,
    server_id: u64,
    server_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub resource: SharedResourceIdentity,
    pub connection_id: u64,
    pub started_second: u64,
    login: String,
    version: String,
    server_id: u64,
    server_name: String,
}

pub(crate) async fn platform<R: QueryRead>(reader: &mut R) -> Result<Platform> {
    let row = one(reader, culprit_mysql_knowledge::instance::PLATFORM_SQL, vec![]).await?;
    let decoded = culprit_mysql_knowledge::instance::decode_platform(&row)?;
    Ok(Platform {
        version: decoded.version,
        flavor: decoded.flavor,
        performance_schema: decoded.performance_schema,
        observed_at: decoded.observed_at,
        connection_id: decoded.connection_id,
        login: decoded.login,
        server_id: decoded.server_id,
        server_name: decoded.server_name,
    })
}

impl Platform {
    /// Reuse a native connection point already observed by the selected source; no new probe or inferred owner.
    pub(crate) fn from_connection(connection: &super::metadata::ConnectionContext) -> Self {
        Self {
            version: connection.version.clone(),
            flavor: connection.flavor,
            performance_schema: connection.performance_schema,
            observed_at: connection.at.clone(),
            connection_id: connection.connection_id,
            login: connection.login.clone(),
            server_id: connection.server_id,
            server_name: connection.server_name.clone(),
        }
    }

    /// Only call after the owning source has qualified the native product and UUID availability.
    pub(crate) async fn identify<R: QueryRead>(&self, reader: &mut R, configuration: &Rec) -> Result<Identity> {
        let resource = culprit_mysql_knowledge::instance::decode_member(self.flavor, configuration)?;
        Ok(Identity {
            resource,
            connection_id: self.connection_id,
            started_second: super::metadata::process_started_second(reader, self.flavor).await?,
            login: self.login.clone(),
            version: self.version.clone(),
            server_id: self.server_id,
            server_name: self.server_name.clone(),
        })
    }
}

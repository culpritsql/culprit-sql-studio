//! Fixed native status inventory shared by the existing scan and explicit original captures.
//! SHOW reads native metadata/counters only. No FLUSH, configuration change or cluster-address collection.
//! https://mariadb.com/docs/galera-cluster/reference/galera-cluster-status-variables
use super::{instance, invalid, one, text};
use crate::{connect::Flavor, read::QueryRead, rows::Rec};
use culprit_model::{Error, ErrorCode, Result};
use culprit_mysql_knowledge::galera::{
    ClusterHealth, GaleraRead, MariadbGaleraMetadata, MariadbGaleraPoint, Status as DeclaredStatus, flag,
};

#[derive(Clone, Debug)]
pub(crate) struct Context {
    pub instance: instance::Identity,
    pub metadata: MariadbGaleraMetadata,
}
impl Context {
    pub(crate) fn same_source(&self, other: &Self) -> bool {
        self.instance == other.instance && self.metadata.enabled == other.metadata.enabled
    }
}
pub(crate) fn supported(flavor: Flavor, version: &str) -> bool {
    use culprit_mysql_knowledge::reads::{Availability, AvailabilityRule, ServerFeatures};
    AvailabilityRule::Galera.available(ServerFeatures {
        flavor,
        version,
        performance_schema: false,
        slow_log_table: false,
        quantile_columns: false,
    }) == Availability::Available
}
pub(crate) fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::message!("provider.mysql.galera.unsupported"))
}
pub(crate) async fn context(reader: &mut impl QueryRead) -> Result<Context> {
    let platform = instance::platform(reader).await?;
    if !supported(platform.flavor, &platform.version) {
        return Err(unsupported());
    }
    let configuration = one(
        reader,
        "SELECT @@GLOBAL.server_uid AS server_uid,
        (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_VARIABLES WHERE VARIABLE_NAME='WSREP_ON') AS wsrep_on,
        DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at",
        vec![],
    )
    .await?;
    let instance = platform.identify(reader, &configuration).await?;
    let metadata = MariadbGaleraMetadata {
        observed_at: text(&configuration, "observed_at")?,
        enabled: flag(configuration.native_text("wsrep_on")?.as_deref())?,
    };
    if !metadata.is_valid() {
        return Err(invalid());
    }
    Ok(Context { instance, metadata })
}

pub(crate) struct Status(DeclaredStatus);

impl Status {
    fn decode(rows: Vec<Rec>, read: GaleraRead) -> Result<Self> {
        DeclaredStatus::decode(
            read,
            rows.into_iter().map(|row| Ok((text(&row, "variable_name")?, row.native_text("value")?))),
        )
        .map(Self)
    }

    pub(crate) fn point(&self, from: &str, until: &str) -> Result<MariadbGaleraPoint> {
        self.0.point(from, until)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn complete(&self) -> bool {
        self.0.complete()
    }
}

async fn status(reader: &mut impl QueryRead, read: GaleraRead) -> Result<Status> {
    Status::decode(reader.read(&read.query(), vec![], read.fields().len() + 1).await?, read)
}

pub(crate) async fn capture_status(reader: &mut impl QueryRead) -> Result<Status> {
    status(reader, GaleraRead::Selected).await
}

pub(crate) async fn scan(reader: &mut impl QueryRead) -> Result<ClusterHealth> {
    status(reader, GaleraRead::Scan).await?.0.cluster_health()
}

#[cfg(test)]
pub(crate) mod tests;

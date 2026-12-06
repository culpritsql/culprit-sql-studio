//! Fixed native status inventory shared by the existing scan and explicit original captures.
//! SHOW reads native metadata/counters only. No FLUSH, configuration change or cluster-address collection.
//! https://mariadb.com/docs/galera-cluster/reference/galera-cluster-status-variables
use super::{instance, one, text};
use crate::{read::QueryRead, rows::Rec};
use culprit_model::Result;
use culprit_mysql_knowledge::galera::{
    CONTEXT_SQL, ClusterHealth, GaleraRead, MariadbGaleraMetadata, MariadbGaleraPoint, Status as DeclaredStatus,
    decode_metadata,
};
pub(crate) use culprit_mysql_knowledge::galera::{supported, unsupported};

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
pub(crate) async fn context(reader: &mut impl QueryRead) -> Result<Context> {
    let platform = instance::platform(reader).await?;
    if !supported(platform.flavor, &platform.version) {
        return Err(unsupported());
    }
    let configuration = one(reader, CONTEXT_SQL, vec![]).await?;
    let instance = platform.identify(reader, &configuration).await?;
    let metadata = decode_metadata(&configuration)?;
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

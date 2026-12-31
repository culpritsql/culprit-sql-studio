//! A resource is admissible only when its identity and every supported read agree at both bounds.
use crate::{
    reads::{native::instance, session::QueryRead},
    resource_discovery::{DiscoveredInstance, InstanceRead},
};
use culprit_model::{Error, ErrorCode, Result, message};
use culprit_protocol::CollectionStop;

pub async fn discover(reader: &mut impl QueryRead) -> Result<DiscoveredInstance> {
    let (before, reads, _) = identify(reader).await?;
    let (after, after_reads, observed_at) = identify(reader).await?;
    if before != after || reads != after_reads {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(DiscoveredInstance { identity: before.resource, reads, observed_at })
}
async fn identify<R: QueryRead>(reader: &mut R) -> Result<(instance::Identity, Vec<InstanceRead>, String)> {
    let platform = instance::platform(reader).await?;
    let reads = super::recipes::instance_reads(&platform);
    if reads.is_empty() {
        return Err(unsupported());
    }
    let sql = instance::configuration_query(platform.flavor, &platform.version).ok_or_else(unsupported)?;
    let row = crate::reads::native::one(reader, sql, vec![]).await?;
    let identity = platform.identify(reader, &row).await?;
    Ok((identity, reads, platform.observed_at))
}

pub(super) fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, message!("collection.unsupported"))
}

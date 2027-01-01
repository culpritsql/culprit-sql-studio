//! A resource is admissible only when its identity and every supported read agree at both bounds.
use crate::{
    reads::{
        InstanceRead, InstanceVisitor,
        capture::instance::InstanceQuery,
        native::instance::{self, Platform},
        session::QueryRead,
    },
    resource_discovery::DiscoveredInstance,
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
    let reads = offered(&platform);
    if reads.is_empty() {
        return Err(unsupported());
    }
    let sql = instance::configuration_query(platform.flavor, &platform.version).ok_or_else(unsupported)?;
    let row = crate::reads::native::one(reader, sql, vec![]).await?;
    let identity = platform.identify(reader, &row).await?;
    Ok((identity, reads, platform.observed_at))
}

/// What such a server has an answer to, in the order of the table.
pub fn offered(platform: &Platform) -> Vec<InstanceRead> {
    struct IsOffered<'a>(&'a Platform);
    impl InstanceVisitor for IsOffered<'_> {
        type Output = bool;
        fn read<Q: InstanceQuery>(self) -> bool {
            Q::is_offered(self.0)
        }
    }
    InstanceRead::ALL.iter().copied().filter(|read| read.visit(IsOffered(platform))).collect()
}

pub(in crate::reads) fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, message!("collection.unsupported"))
}

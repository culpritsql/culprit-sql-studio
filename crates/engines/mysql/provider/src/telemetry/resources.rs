//! A hosting instance is discovered once; each native source declares the profiles it actually supports.
use crate::{
    connect::{Connector, Scope},
    native::instance,
    read::{OwnedRead, ReadSession, confirmed_result},
};
use culprit_model::{Error, ErrorCode, Result, message};
use culprit_mysql_knowledge::resource_discovery::{DiscoveredInstance, InstanceRead};
use culprit_protocol::{CollectionBudget, CollectionStop};
use std::sync::Arc;

pub(crate) async fn discover<T: Send>(
    connector: Arc<Connector>,
    budget: &CollectionBudget,
    bind: impl FnOnce(DiscoveredInstance) -> Result<T> + Send,
) -> Result<T> {
    budget.validate()?;
    let mut reader = ReadSession::new(connector, budget.clone(), Scope::Server);
    discover_from(&mut reader, bind).await
}

async fn discover_from<R: OwnedRead, T: Send>(
    reader: &mut R,
    bind: impl FnOnce(DiscoveredInstance) -> Result<T> + Send,
) -> Result<T> {
    let result = async {
        let (before, reads, _) = identify(reader).await?;
        let (after, after_reads, observed_at) = identify(reader).await?;
        if before != after || reads != after_reads {
            return Err(CollectionStop::SourceChanged.error());
        }
        bind(DiscoveredInstance { identity: before.resource, reads, observed_at })
    }
    .await;
    confirmed_result(reader, result).await
}

async fn identify<R: OwnedRead>(reader: &mut R) -> Result<(instance::Identity, Vec<InstanceRead>, String)> {
    let platform = instance::platform(reader).await?;
    let reads = super::recipes::instance_reads(&platform);
    if reads.is_empty() {
        return Err(unsupported());
    }
    let sql = instance::configuration_query(platform.flavor, &platform.version).ok_or_else(unsupported)?;
    let row = crate::native::one(reader, sql, vec![]).await?;
    let identity = platform.identify(reader, &row).await?;
    Ok((identity, reads, platform.observed_at))
}

fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, message!("collection.unsupported"))
}

#[cfg(test)]
mod tests;

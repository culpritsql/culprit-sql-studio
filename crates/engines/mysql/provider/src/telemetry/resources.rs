//! A hosting instance is discovered once; each native source declares the profiles it actually supports.
use crate::{
    connect::{Connector, Scope},
    read::{OwnedRead, ReadSession, confirmed_result},
};
#[cfg(test)]
use culprit_model::ErrorCode;
use culprit_model::Result;
use culprit_mysql_knowledge::resource_discovery::DiscoveredInstance;
#[cfg(test)]
use culprit_mysql_knowledge::resource_discovery::InstanceRead;
use culprit_protocol::CollectionBudget;
#[cfg(test)]
use culprit_protocol::CollectionStop;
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
    let result = culprit_mysql_knowledge::reads::capture::resources::discover(reader).await.and_then(bind);
    let result = confirmed_result(reader, result).await;
    culprit_read::locate_stop(result, reader.stopped_read())
}
#[cfg(test)]
mod tests;

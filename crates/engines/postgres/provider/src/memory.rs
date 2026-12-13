//! Own the shared-resource connection through shutdown, including failed observations.
use crate::{
    connect::Connector,
    native::memory,
    read::{ApplicationReadScope, NativeRead, ReadSession},
};

pub(crate) async fn collect(connector: &Connector, scope: ApplicationReadScope) -> memory::Observation {
    let mut reader = ReadSession::new(connector.clone(), memory::scan_budget()).under_scope(scope);
    collect_from(&mut reader, &connector.host, connector.port).await
}

pub async fn collect_from<R: NativeRead>(reader: &mut R, host: &str, port: u16) -> memory::Observation {
    let result = memory::read_snapshot(reader, host, port).await;
    memory::complete(result, reader.close().await)
}

#[cfg(test)]
mod tests;

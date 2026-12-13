//! Scan projection owns the native allocation read until shutdown is confirmed. Allocation size alone is not a
//! pressure assessment; the same native reader/projection serves explicit instance collection.
use crate::{
    connect::Connector,
    native,
    read::{NativeRead, ReadSession},
    sources,
};
use culprit_model::{Coverage, native_counters::NativeCounterSet};
use culprit_protocol::{CollectionStop, SourceShutdown};

pub(crate) async fn collect(
    connector: &Connector,
    version: u32,
    scope: crate::read::ApplicationReadScope,
) -> (Option<Vec<NativeCounterSet>>, Coverage) {
    if !native::memory::supported(version) {
        let mut coverage = Coverage::default();
        coverage.not_applicable(
            &sources::SHARED_MEMORY_ALLOCATIONS,
            culprit_model::message!("provider.postgres.shared_memory_allocations.unavailable_version"),
        );
        return (None, coverage);
    }
    let budget = native::memory::scan_budget();
    let mut reader = ReadSession::new(connector.clone(), budget).under_scope(scope);
    collect_from(&mut reader, &connector.host, connector.port).await
}

pub async fn collect_from<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
) -> (Option<Vec<NativeCounterSet>>, Coverage) {
    let result = native::memory::read_snapshot(reader, host, port).await;
    let result = if reader.close().await == SourceShutdown::Unconfirmed {
        Err(CollectionStop::CancellationUnconfirmed.error())
    } else {
        result
    };
    let mut coverage = Coverage::default();
    let counters = coverage.read_rows(&sources::SHARED_MEMORY_ALLOCATIONS, result);
    (counters, coverage)
}

#[cfg(test)]
mod tests;

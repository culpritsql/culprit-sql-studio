//! Scan projection owns the native allocation read until shutdown is confirmed. Allocation size alone is not a
//! pressure assessment; the same native reader/projection serves explicit instance collection.
use crate::{
    connect::Connector,
    native,
    read::{NativeRead, ReadSession},
    sources,
};
use culprit_model::{Coverage, Result, native_counters::NativeCounterSet};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};

const MAX_MEMORY_SNAPSHOT_ROWS: u32 = 4096;
const MAX_MEMORY_SNAPSHOT_QUERIES: u32 = 5;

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
    let budget = CollectionBudget {
        max_queries: MAX_MEMORY_SNAPSHOT_QUERIES,
        max_snapshot_rows: MAX_MEMORY_SNAPSHOT_ROWS,
        ..Default::default()
    };
    let mut reader = ReadSession::new(connector.clone(), budget).under_scope(scope);
    collect_from(&mut reader, &connector.host, connector.port).await
}

async fn collect_from<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
) -> (Option<Vec<NativeCounterSet>>, Coverage) {
    let result = read_snapshot(reader, host, port).await;
    let result = if reader.close().await == SourceShutdown::Unconfirmed {
        Err(CollectionStop::CancellationUnconfirmed.error())
    } else {
        result
    };
    let mut coverage = Coverage::default();
    let counters = coverage.read_rows(&sources::SHARED_MEMORY_ALLOCATIONS, result);
    (counters, coverage)
}

async fn read_snapshot<R: NativeRead>(reader: &mut R, host: &str, port: u16) -> Result<Vec<NativeCounterSet>> {
    let before = native::metadata::read(reader, host, port).await?;
    match native::memory::access(reader, before.version).await? {
        native::memory::Access::Available => {}
        native::memory::Access::Restricted => return Err(native::memory::permission_error()),
        native::memory::Access::Unsupported => return Err(CollectionStop::SourceChanged.error()),
    }
    let values =
        native::memory::read(reader, before.version, &before.started_at, MAX_MEMORY_SNAPSHOT_ROWS as usize).await?;
    let after = native::metadata::read(reader, host, port).await?;
    if !before.same_source(&after) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::test_support::{Reader, metadata_with, row};
    use culprit_core::{SnapshotOptIn, SourceState};

    #[tokio::test]
    async fn opt_in_spec_matches_shared_memory_scan_coverage() {
        let metadata = metadata_with("f", "2026-11-14T00:00:00Z");
        let mut reader = Reader {
            replies: [
                Ok(vec![metadata.clone()]),
                Ok(vec![row(&[("can_read", Some("t"))])]),
                Ok(vec![row(&[(
                    "native_values",
                    Some(r#"{"name":"Buffer Blocks","off":"8192","size":"42","allocated_size":"48"}"#),
                )])]),
                Ok(vec![metadata]),
            ]
            .into(),
            ..Default::default()
        };
        let (samples, coverage) = collect_from(&mut reader, "fixture.invalid", 5432).await;
        assert_eq!(samples.unwrap().len(), 1);
        assert!(reader.closed);
        let outcomes = coverage.outcomes();
        assert_eq!(
            outcomes.iter().map(|source| source.source.as_str()).collect::<Vec<_>>(),
            culprit_core::native_spec(crate::native_owner()).snapshot_opt_in_sources(SnapshotOptIn::SharedResources)
        );
        assert_eq!(outcomes[0].state, SourceState::Collected);
    }
}

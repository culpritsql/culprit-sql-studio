//! Provider-owned recipes over the common capture contract and bounded native reader.
use culprit_core::telemetry::PostgresQuestion;

mod activity;
mod blocking;
pub(crate) mod focused;
#[cfg(test)]
mod native_tests;
#[cfg(test)]
mod profile_native_tests;
mod readable_secondary_recovery;
mod recipes;
mod settings_profile;
mod snapshot_io;
mod statement_profile;
mod transaction_metadata;
use crate::connect::Connector;
use crate::native;
use crate::native::metadata::{self, Metadata};

use crate::read::{NativeRead, ReadSession};
use crate::rows::Row;
use culprit_core::read_adapter::{BoundPagedReader, PostgresPageBinding, SnapshotSource, postgres_page_dataset};
use culprit_core::{Error, ErrorCode, Result, telemetry::*};
use culprit_read::ReadBatch;
pub(crate) use recipes::{declarations, open as source, profile_selectors, profile_source};
use snapshot_io::SnapshotIo;
mod page_rows;
mod paged;
use culprit_postgres_knowledge::paged_capture::PageRead as Recipe;
use paged::PostgresSnapshotReader;

type BoundPostgresSource<R> = SnapshotSource<BoundPagedReader<PostgresSnapshotReader<R>, PostgresPageBinding>>;

fn bound_source<R: SnapshotIo>(
    reader: PostgresSnapshotReader<R>,
    request: &CollectionRequest,
) -> Result<BoundPostgresSource<R>> {
    SnapshotSource::new(BoundPagedReader::new(reader, PostgresPageBinding::new(request)), request)
}
pub(crate) async fn resources(
    connector: Connector,
    request: &ResourceDiscoveryRequest,
) -> Result<Vec<CollectionResource>> {
    request.budget.validate()?;
    if request.kind != SharedResourceKind::Instance {
        return Err(Error::new(ErrorCode::Unsupported, culprit_core::t!("collection.unsupported")));
    }
    let host = connector.host.clone();
    let port = connector.port;
    let mut reader = ReadSession::new(connector, request.budget.clone());
    let result = async {
        let metadata = metadata::read(&mut reader, &host, port).await?;
        let instance = native::instance::read(&mut reader, metadata.version).await?;
        let collections = recipes::collections_for(&instance.identity);
        let resources =
            vec![CollectionResource { identity: instance.identity, observed_at: instance.observed_at, collections }];
        request.validate_result(&resources)?;
        Ok(resources)
    }
    .await;
    if reader.close().await == SourceShutdown::Unconfirmed {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    result
}

fn snapshot_source(
    connector: Connector,
    request: &CollectionRequest,
    recipe: Recipe,
) -> Result<Box<dyn TelemetrySource>> {
    snapshot_source_with_profile(connector, request, recipe, None)
}
fn snapshot_source_with_profile(
    connector: Connector,
    request: &CollectionRequest,
    recipe: Recipe,
    profile: Option<culprit_core::read_adapter::SourceProfileGuard>,
) -> Result<Box<dyn TelemetrySource>> {
    let io = ReadSession::new(connector.clone(), request.budget.clone());
    let io = match &profile {
        Some(profile) => io.with_profile(profile.native_guard()),
        None => io,
    };
    let reader = PostgresSnapshotReader {
        owner: connector.owner(),
        host: connector.host.clone(),
        port: connector.port,
        io,
        budget: request.budget.clone(),
        recipe,
        metadata: None,
        instance: None,
        memory_access: native::memory::Access::Unsupported,
        rows_read: 0,
        acquisition: None,
        generation: None,
        subject: request.subject.clone(),
        required_major: profile
            .as_ref()
            .and_then(|guard| guard.builtin_policy())
            .map(crate::builtin_safety::validated_major)
            .transpose()?,
        profile: profile.map(|guard| guard.native_guard()),
    };
    Ok(Box::new(bound_source(reader, request)?))
}
pub(crate) fn safety_source(
    connector: Connector,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> Result<Box<dyn TelemetrySource>> {
    match &request.selection {
        CollectionSelection::Activity { focus: None } => activity::profile_source(connector, request, profile),
        CollectionSelection::Activity { focus: Some(_) } => blocking::profile_source(connector, request, profile),
        CollectionSelection::SourceRead { focus, .. }
            if focus.question == SourceReadQuestion::ReadableSecondaryRecovery =>
        {
            readable_secondary_recovery::profile_source(connector, request, profile)
        }
        CollectionSelection::SourceRead { focus, .. }
            if focus.question == SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata) =>
        {
            transaction_metadata::profile_source(connector, request, profile)
        }
        CollectionSelection::Snapshot {
            dataset: SnapshotDataset::MaintenanceProgress | SnapshotDataset::CurrentRequestWork,
            source: None,
            focus: Some(SnapshotSelectionFocus::Request(_)),
            target: None,
            partition: None,
        } => crate::progress::profile_source(connector, request, profile),
        _ => Err(CollectionStop::SourceChanged.error()),
    }
}

fn required_major(profile: Option<&culprit_core::read_adapter::SourceProfileGuard>) -> Result<Option<u32>> {
    profile
        .and_then(culprit_core::read_adapter::SourceProfileGuard::builtin_policy)
        .map(crate::builtin_safety::validated_major)
        .transpose()
}

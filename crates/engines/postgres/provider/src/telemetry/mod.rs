//! Provider-owned recipes over the common capture contract and bounded native reader.
use culprit_core::telemetry::PostgresQuestion;

pub(crate) mod activity;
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
#[cfg(test)]
use crate::native::metadata::{self, Metadata};

use crate::read::{NativeRead, ReadSession};
use crate::rows::Row;
use culprit_core::read_adapter::{BoundPagedReader, PostgresPageBinding, SnapshotSource, postgres_page_dataset};
use culprit_core::{Error, ErrorCode, Result, telemetry::*};
use culprit_read::ReadBatch;
pub(crate) use recipes::{declarations, open as source, profile_selectors, profile_source};
use snapshot_io::SnapshotIo;
mod page_rows;
pub(crate) mod paged;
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
    provider: &crate::PostgresProvider,
    request: &ResourceDiscoveryRequest,
) -> Result<Vec<CollectionResource>> {
    request.budget.validate()?;
    if request.kind != SharedResourceKind::Instance {
        return Err(Error::new(ErrorCode::Unsupported, culprit_core::t!("collection.unsupported")));
    }
    let instance = provider.discover_instance(&request.budget).await?;
    let collections = recipes::collections_for(&instance.identity);
    let resources =
        vec![CollectionResource { identity: instance.identity, observed_at: instance.observed_at, collections }];
    request.validate_result(&resources)?;
    Ok(resources)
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
    let required_major = required_major(profile.as_ref())?;
    let reader = PostgresSnapshotReader::new(
        connector,
        recipe,
        request.subject.clone(),
        request.budget.clone(),
        profile.map(|guard| guard.native_guard()),
        required_major,
    );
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

//! Bind the selected PostgreSQL capture to a host request.
use super::recipes;
use culprit_core::read_adapter::{BoundPagedReader, PostgresPageBinding, SnapshotSource};
use culprit_core::{Error, ErrorCode, Result, telemetry::*};

use culprit_postgres_provider::{
    PostgresProvider,
    capture::{ActivityReader, FocusedProgress, PageRead as Recipe, current_work_budget, job_budget, progress_budget},
};
pub(super) mod activity;
pub(super) mod blocking;
pub(super) mod progress;
pub(super) mod readable_secondary_recovery;
pub(super) mod transaction_metadata;
pub(super) fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
pub(crate) async fn resources(
    provider: &PostgresProvider,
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

fn bound_source<R: culprit_postgres_provider::capture::SnapshotIo>(
    reader: culprit_postgres_provider::capture::PostgresSnapshotReader<R>,
    request: &CollectionRequest,
) -> Result<
    SnapshotSource<
        BoundPagedReader<culprit_postgres_provider::capture::PostgresSnapshotReader<R>, PostgresPageBinding>,
    >,
> {
    SnapshotSource::new(BoundPagedReader::new(reader, PostgresPageBinding::new(request)), request)
}
pub(super) fn snapshot_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    recipe: Recipe,
) -> Result<Box<dyn TelemetrySource>> {
    snapshot_source_with_profile(driver, request, recipe, None)
}
pub(super) fn snapshot_source_with_profile(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    recipe: Recipe,
    profile: Option<culprit_core::read_adapter::SourceProfileGuard>,
) -> Result<Box<dyn TelemetrySource>> {
    let required_major = required_major(profile.as_ref())?;
    let reader = driver.read_pages(
        recipe,
        request.subject.clone(),
        request.budget.clone(),
        profile.map(|guard| guard.native_guard()),
        required_major,
    );
    Ok(Box::new(bound_source(reader, request)?))
}
pub(crate) fn safety_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> Result<Box<dyn TelemetrySource>> {
    match &request.selection {
        CollectionSelection::Activity { focus: None } => activity::profile_source(driver, request, profile),
        CollectionSelection::Activity { focus: Some(_) } => blocking::profile_source(driver, request, profile),
        CollectionSelection::SourceRead { focus, .. }
            if focus.question == SourceReadQuestion::ReadableSecondaryRecovery =>
        {
            readable_secondary_recovery::profile_source(driver, request, profile)
        }
        CollectionSelection::SourceRead { focus, .. }
            if focus.question == SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata) =>
        {
            transaction_metadata::profile_source(driver, request, profile)
        }
        CollectionSelection::Snapshot {
            dataset: SnapshotDataset::MaintenanceProgress | SnapshotDataset::CurrentRequestWork,
            source: None,
            focus: Some(SnapshotSelectionFocus::Request(_)),
            target: None,
            partition: None,
        } => progress::profile_source(driver, request, profile),
        _ => Err(CollectionStop::SourceChanged.error()),
    }
}

fn required_major(profile: Option<&culprit_core::read_adapter::SourceProfileGuard>) -> Result<Option<u32>> {
    profile
        .and_then(culprit_core::read_adapter::SourceProfileGuard::builtin_policy)
        .map(super::builtin_safety::validated_major)
        .transpose()
}

pub(super) fn job_source(driver: &PostgresProvider, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
    use culprit_core::read_adapter::{BoundFrozenReader, FrozenSource, bind_postgres_jobs};
    request.validate()?;
    request.subject.require_database()?;
    if request.selection != CollectionSelection::plain_snapshot(SnapshotDataset::Jobs) {
        return Err(invalid());
    }
    let mut request = request.clone();
    request.budget = job_budget(&request.budget);
    let reader = driver.read_jobs(request.budget.clone());
    Ok(Box::new(FrozenSource::new(BoundFrozenReader::new(Box::new(reader), bind_postgres_jobs, Into::into), &request)?))
}

#[cfg(test)]
mod native_tests;
#[cfg(test)]
mod profile_native_tests;
#[cfg(test)]
mod settings_profile;
#[cfg(test)]
mod statement_profile;
#[cfg(test)]
use culprit_pgwire::rows::Row;
#[cfg(test)]
use culprit_pgwire_host::{Connector, NativeRead, ReadSession};
#[cfg(test)]
use culprit_postgres_provider::native_test_support::inspection::metadata::Metadata;
#[cfg(test)]
use culprit_postgres_provider::{
    capture::{PostgresSnapshotReader, ProgressReader, SnapshotIo},
    native_test_support::inspection::{self, metadata},
};
#[cfg(test)]
use culprit_read::ReadBatch;

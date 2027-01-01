//! Bind the selected PostgreSQL capture to a host request.

use culprit_core::telemetry::SnapshotInput;
use culprit_postgres_knowledge::reads::PostgresQuestion;

use super::recipes;
use crate::SourceProfileAdmission;
use crate::postgres::captures::PostgresPageBinding;
use culprit_core::telemetry::*;
use culprit_model::error::{Error, ErrorCode, Result};
use culprit_model::{error_detail::CollectionStop, identity::SharedResourceKind, releases::Releases};
use culprit_read::{NativeProfileGuard, SnapshotSource};

use culprit_postgres_host::native::{
    PostgresProvider,
    capture::{FocusedProgress, PostgresSnapshotReader, SnapshotIo},
    reads::Read,
};
pub(super) mod activity;
pub(super) mod blocking;
pub(super) mod progress;
pub(super) mod readable_secondary_recovery;
pub(super) mod server_log;
pub(super) mod subscription_writers;
pub(super) mod transaction_metadata;
pub(super) fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
pub(crate) async fn resources(
    provider: &PostgresProvider,
    request: &culprit_protocol::ResourceDiscoveryRequest,
) -> Result<Vec<CollectionResource>> {
    request.budget.validate()?;
    if request.kind != SharedResourceKind::Instance {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let instance = provider.discover_instance(&request.budget).await?;
    let collections = recipes::collections_for(&instance.identity);
    let resources =
        vec![CollectionResource { identity: instance.identity, observed_at: instance.observed_at, collections }];
    request.validate_result(&resources)?;
    Ok(resources)
}

type PostgresPageSource<R> = SnapshotSource<BuiltinCaptureFiles, PostgresSnapshotReader<R>, PostgresPageBinding>;

pub(super) fn bound_source<R: SnapshotIo>(
    reader: PostgresSnapshotReader<R>,
    request: &CollectionRequest,
) -> Result<PostgresPageSource<R>> {
    SnapshotSource::new(reader, PostgresPageBinding, request)
}
/// A scheduled read opens through its row in the table. The arms here are the questions that only an investigation asks.
pub(crate) fn safety_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> Result<Box<TelemetrySource>> {
    if recipes::is_guarded_baseline(request) {
        return recipes::profile_source(driver, request, profile);
    }
    match &request.selection {
        CollectionSelection::Activity { focus: Some(_), .. } => blocking::profile_source(driver, request, profile),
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
        CollectionSelection::SourceRead { focus, .. }
            if focus.question == SourceReadQuestion::Postgres(PostgresQuestion::SubscriptionWriters) =>
        {
            subscription_writers::profile_source(driver, request, profile)
        }
        CollectionSelection::Snapshot {
            dataset: SnapshotDataset::MaintenanceProgress | SnapshotDataset::CurrentRequestWork,
            input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(_), partition: None }),
        } => progress::profile_source(driver, request, profile),
        _ => Err(CollectionStop::SourceChanged.error()),
    }
}

/// Keep the driver's version decision with the exact native guard that authorized this request.
/// Snapshot readers require the verdict on open. Focused readers own its refusal during describe.
#[derive(Clone)]
pub(super) struct ReadProfile {
    guard: NativeProfileGuard,
    approved: Result<Option<Releases>>,
}

impl ReadProfile {
    pub(super) fn bind(request: &CollectionRequest, admission: &SourceProfileAdmission) -> Result<Self> {
        let guard = admission.open_guard(request)?;
        let approved = admission.builtin_policy().map(super::builtin_safety::approved_releases).transpose();
        Ok(Self { guard, approved })
    }

    pub(super) fn into_reader(profile: Option<Self>) -> (Option<NativeProfileGuard>, Result<Option<Releases>>) {
        profile.map_or((None, Ok(None)), |profile| (Some(profile.guard), profile.approved))
    }
}

pub(super) fn job_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    profile: Option<ReadProfile>,
) -> Result<Box<TelemetrySource>> {
    use crate::postgres::captures::bind_postgres_jobs;
    use culprit_read::FrozenSource;
    request.validate()?;
    request.subject.require_database()?;
    if request.selection != CollectionSelection::plain_snapshot(SnapshotDataset::Jobs) {
        return Err(invalid());
    }
    let mut request = request.clone();
    request.budget = Read::Jobs.bounded(&request.budget);
    let (guard, approved) = ReadProfile::into_reader(profile);
    let reader = driver.read_jobs(request.budget.clone(), guard, approved?);
    Ok(Box::new(FrozenSource::bind(Box::new(reader), bind_postgres_jobs, &request)?))
}

#[cfg(test)]
mod admission_tests;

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
use culprit_pgwire_host::{NativeRead, ReadSession};
#[cfg(test)]
use culprit_postgres_provider::native_test_support::inspection::metadata::Metadata;
#[cfg(test)]
use culprit_postgres_provider::{
    capture::ProgressReader,
    native_test_support::inspection::{self, metadata},
};
#[cfg(test)]
use culprit_read::ReadBatch;
#[cfg(test)]
mod job_tests;

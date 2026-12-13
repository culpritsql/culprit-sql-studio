//! Bind the selected PostgreSQL capture to a host request.
use super::recipes;
use culprit_core::read_adapter::{BoundPagedReader, PostgresPageBinding, SnapshotSource};
use culprit_core::{Error, ErrorCode, Result, telemetry::*};

use culprit_postgres_provider::{
    PostgresProvider,
    capture::{
        ActivityReader, FocusedProgress, PostgresSnapshotReader, SnapshotIo, current_work_budget, job_budget,
        progress_budget,
    },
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

type PostgresPageSource<R> = SnapshotSource<BoundPagedReader<PostgresSnapshotReader<R>, PostgresPageBinding>>;

pub(super) fn bound_source<R: SnapshotIo>(
    reader: PostgresSnapshotReader<R>,
    request: &CollectionRequest,
) -> Result<PostgresPageSource<R>> {
    SnapshotSource::new(BoundPagedReader::new(reader, PostgresPageBinding::new(request)), request)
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

pub(super) fn required_major(profile: Option<&culprit_core::read_adapter::SourceProfileGuard>) -> Result<Option<u32>> {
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
mod admission_tests {
    use super::*;
    use culprit_core::{ConnectionSpec, TelemetryProvider, telemetry::MssqlDataset};

    #[test]
    fn task_space_is_explicitly_unsupported_without_connecting_or_starting_a_runtime() {
        let provider = crate::registry::postgres::PostgresBinding::new(&ConnectionSpec {
            engine: Some(culprit_core::engine_ids::POSTGRES),
            host: "fixture.invalid".into(),
            port: Some(9),
            database: Some("fixture".into()),
            user: Some("monitor".into()),
            ..Default::default()
        })
        .unwrap();
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::TaskSpace)),
            budget: CollectionBudget::default(),
        };
        assert_eq!(
            provider.telemetry_source(culprit_core::TelemetryRequest::Ordinary(&request)).err().unwrap().code,
            culprit_core::ErrorCode::Unsupported
        );
    }
}

#[cfg(all(test, feature = "collector"))]
mod native_tests;
#[cfg(all(test, feature = "collector"))]
mod profile_native_tests;
#[cfg(test)]
mod settings_profile;
#[cfg(all(test, feature = "collector"))]
mod statement_profile;
#[cfg(test)]
use culprit_pgwire::rows::Row;
#[cfg(test)]
use culprit_pgwire_host::{NativeRead, ReadSession};
#[cfg(test)]
use culprit_postgres_provider::native_test_support::inspection::metadata::Metadata;
#[cfg(test)]
use culprit_postgres_provider::{
    capture::{PageRead as Recipe, ProgressReader},
    native_test_support::inspection::{self, metadata},
};
#[cfg(test)]
use culprit_read::ReadBatch;
#[cfg(test)]
mod job_tests;

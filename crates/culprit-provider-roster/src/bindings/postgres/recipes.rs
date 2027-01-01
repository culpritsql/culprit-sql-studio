//! Bind each PostgreSQL read to its dataset, its request and its reader, without source I/O.

use super::builtin_safety;
use super::telemetry::{
    ReadProfile, activity, blocking, bound_source, invalid, job_source, progress, readable_secondary_recovery,
    server_log, subscription_writers, transaction_metadata,
};
use crate::SourceProfileAdmission;
use culprit_core::telemetry::*;
use culprit_model::error::{Error, ErrorCode, Result};
use culprit_model::identity::SharedResourceIdentity;
use culprit_portable_roster::engine_ids;
use culprit_postgres_host::native::{
    PostgresProvider,
    reads::{Fills, PageRead, Read},
};
use culprit_protocol::{CollectionSubject, RecipePurpose};

fn collection(read: Read) -> TelemetryCollection {
    match read.fills() {
        Fills::Activity => TelemetryCollection::Activity,
        Fills::Dataset(dataset) => TelemetryCollection::Snapshot(dataset.map_native(NativeDataset::Postgres)),
    }
}
pub(super) fn selector(read: Read) -> RecipeSelector {
    match read {
        Read::MaintenanceProgress => RecipeSelector::Focused(FocusedRecipeKind::MaintenanceProgress),
        Read::CurrentRequestWork => RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
        Read::Blocking => RecipeSelector::Focused(FocusedRecipeKind::Blocking),
        _ => RecipeSelector::Collection(collection(read)),
    }
}
fn open_profile(
    read: Read,
    driver: &PostgresProvider,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> Result<Box<TelemetrySource>> {
    match read {
        Read::Activity => activity::profile_source(driver, request, profile),
        Read::Jobs | Read::Page(_) => {
            if read.bounded(&request.budget) != request.budget {
                return Err(invalid());
            }
            let guard = Some(ReadProfile::bind(request, profile)?);
            match read {
                Read::Page(page) => {
                    // Only this one is about the whole server.
                    if page != PageRead::InstanceOperational {
                        request.subject.require_database()?;
                    }
                    snapshot_source_with_profile(driver, request, page, guard)
                }
                _ => job_source(driver, request, guard),
            }
        }
        _ => Err(unsupported()),
    }
}
fn open_read(read: Read, driver: &PostgresProvider, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    match read {
        Read::Jobs => job_source(driver, request, None),
        Read::Activity => activity::source(driver, request),
        Read::TransactionMetadata => transaction_metadata::source(driver, request),
        Read::SubscriptionWriters => subscription_writers::source(driver, request),
        Read::ReadableSecondaryRecovery => readable_secondary_recovery::source(driver, request),
        Read::Blocking => blocking::source(driver, request),
        Read::NativeFailures => server_log::source(driver, request),
        Read::MaintenanceProgress | Read::CurrentRequestWork => progress::source(driver, request),
        Read::Page(page) => snapshot_source(driver, request, page),
    }
}

pub(super) fn snapshot_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    page: PageRead,
) -> Result<Box<TelemetrySource>> {
    snapshot_source_with_profile(driver, request, page, None)
}
pub(super) fn snapshot_source_with_profile(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    page: PageRead,
    profile: Option<ReadProfile>,
) -> Result<Box<TelemetrySource>> {
    let (guard, approved) = ReadProfile::into_reader(profile);
    let reader = driver.read_pages(page, request.subject.clone(), request.budget.clone(), guard, approved?);
    Ok(Box::new(bound_source(reader, request)?))
}

fn bind_descriptor(read: Read) -> RecipeDescriptor {
    let declared = read.declared();
    RecipeDescriptor {
        id: declared.id.into(),
        version: declared.version,
        late_by_seconds: 0,
        purpose: declared.purpose,
        selector: selector(read),
        subjects: declared.subjects.to_vec(),
        budget: declared.limit.clone(),
        admission: RecipeAdmission::builtin(builtin_safety::policy(read, selector(read))),
        keeps_seconds: None,
        uses: None,
    }
}
fn is_about(read: Read, subject: &CollectionSubject) -> bool {
    read.declared().subjects.iter().any(|known| known.accepts(subject))
}
fn accepts(read: Read, request: &CollectionRequest) -> bool {
    selector(read).matches(request) && is_about(read, &request.subject)
}
fn bounded_request(read: Read, request: &CollectionRequest) -> CollectionRequest {
    request.within(&read.declared().limit)
}

fn guarded_baseline(request: &CollectionRequest) -> Option<Read> {
    let is_one = |read: &Read| read.declared().purpose.serves(RecipePurpose::Baseline) && read.declared().is_guarded();
    Read::ALL.iter().copied().find(|read| is_one(read) && accepts(*read, request))
}
pub(crate) fn is_guarded_baseline(request: &CollectionRequest) -> bool {
    guarded_baseline(request).is_some()
}
pub(crate) fn profile_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> Result<Box<TelemetrySource>> {
    request.validate()?;
    open_profile(guarded_baseline(request).ok_or_else(unsupported)?, driver, request, profile)
}

pub(crate) fn declarations() -> Vec<RecipeDescriptor> {
    Read::ALL.iter().copied().map(bind_descriptor).collect()
}

pub(super) fn collections_for(resource: &SharedResourceIdentity) -> Vec<TelemetryCollection> {
    if resource.engine != engine_ids::POSTGRES {
        return Vec::new();
    }
    let subject = CollectionSubject::Shared { resource: resource.clone() };
    Read::ALL.iter().copied().filter(|read| is_about(*read, &subject)).map(collection).collect()
}

pub(crate) fn open(driver: &PostgresProvider, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    request.validate()?;
    if matches!(&request.subject, CollectionSubject::Shared { resource } if resource.engine != engine_ids::POSTGRES) {
        return Err(unsupported());
    }
    let read = Read::ALL.iter().copied().find(|read| accepts(*read, request)).ok_or_else(unsupported)?;
    let bounded = bounded_request(read, request);
    bounded.budget.validate()?;
    open_read(read, driver, &bounded)
}

fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
}

#[cfg(test)]
pub(super) mod tests;

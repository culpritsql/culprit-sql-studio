//! Bind each PostgreSQL read to its dataset, its request and its reader, without source I/O.

use super::builtin_safety;
use super::telemetry::{
    ReadProfile, activity, blocking, bound_source, invalid, job_source, progress, readable_secondary_recovery,
    transaction_metadata,
};
use crate::SourceProfileAdmission;
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::*;
use culprit_model::error::{Error, ErrorCode, Result};
use culprit_model::identity::SharedResourceIdentity;
use culprit_portable_roster::engine_ids;
use culprit_postgres_host::native::{
    PostgresProvider,
    capture::PageRead as Recipe,
    recipes::{REGISTRATIONS, Registration, Route},
};
use culprit_postgres_portable::capture::PostgresDataset;
use culprit_protocol::{CollectionSubject, RecipePurpose};

fn collection(route: Route) -> TelemetryCollection {
    match route {
        Route::Jobs => TelemetryCollection::Snapshot(SnapshotDataset::Jobs),
        Route::Activity | Route::Blocking => TelemetryCollection::Activity,
        Route::MaintenanceProgress => TelemetryCollection::Snapshot(SnapshotDataset::MaintenanceProgress),
        Route::CurrentRequestWork => TelemetryCollection::Snapshot(SnapshotDataset::CurrentRequestWork),
        Route::TransactionMetadata => TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Postgres(
            PostgresDataset::TransactionMetadata,
        ))),
        Route::ReadableSecondaryRecovery => TelemetryCollection::Snapshot(SnapshotDataset::ReadableSecondaryRecovery),
        Route::Snapshot(recipe) => TelemetryCollection::Snapshot(recipe.dataset()),
    }
}
fn selector(route: Route) -> RecipeSelector {
    match route {
        Route::MaintenanceProgress => RecipeSelector::Focused(FocusedRecipeKind::MaintenanceProgress),
        Route::CurrentRequestWork => RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
        Route::Blocking => RecipeSelector::Focused(FocusedRecipeKind::Blocking),
        _ => RecipeSelector::Collection(collection(route)),
    }
}
fn open_profile(
    route: Route,
    driver: &PostgresProvider,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> Result<Box<TelemetrySource>> {
    match route {
        Route::Activity => activity::profile_source(driver, request, profile),
        Route::Jobs | Route::Snapshot(_) => {
            if route.bounded(&request.budget) != request.budget {
                return Err(invalid());
            }
            let guard = Some(ReadProfile::bind(request, profile)?);
            match route {
                Route::Snapshot(recipe) => {
                    // Only this one is about the whole server.
                    if recipe != Recipe::InstanceOperational {
                        request.subject.require_database()?;
                    }
                    snapshot_source_with_profile(driver, request, recipe, guard)
                }
                _ => job_source(driver, request, guard),
            }
        }
        _ => Err(unsupported()),
    }
}
fn open_route(route: Route, driver: &PostgresProvider, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    match route {
        Route::Jobs => job_source(driver, request, None),
        Route::Activity => activity::source(driver, request),
        Route::TransactionMetadata => transaction_metadata::source(driver, request),
        Route::ReadableSecondaryRecovery => readable_secondary_recovery::source(driver, request),
        Route::Blocking => blocking::source(driver, request),
        Route::MaintenanceProgress | Route::CurrentRequestWork => progress::source(driver, request),
        Route::Snapshot(recipe) => snapshot_source(driver, request, recipe),
    }
}

pub(super) fn snapshot_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    recipe: Recipe,
) -> Result<Box<TelemetrySource>> {
    snapshot_source_with_profile(driver, request, recipe, None)
}
pub(super) fn snapshot_source_with_profile(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    recipe: Recipe,
    profile: Option<ReadProfile>,
) -> Result<Box<TelemetrySource>> {
    let (guard, approved) = ReadProfile::into_reader(profile);
    let reader = driver.read_pages(recipe, request.subject.clone(), request.budget.clone(), guard, approved?);
    Ok(Box::new(bound_source(reader, request)?))
}

fn bind_descriptor(registration: &Registration) -> RecipeDescriptor {
    let selector = selector(registration.route);
    RecipeDescriptor {
        id: registration.id.into(),
        version: registration.version,
        late_by_seconds: 0,
        purpose: registration.purpose,
        selector: selector.clone(),
        subjects: vec![registration.subject],
        budget: registration.limit.clone(),
        admission: RecipeAdmission::builtin(builtin_safety::policy(registration, selector)),
        keeps_seconds: None,
        uses: None,
    }
}
fn accepts(registration: &Registration, request: &CollectionRequest) -> bool {
    selector(registration.route).matches(request) && registration.subject.accepts(&request.subject)
}
fn bounded_request(registration: &Registration, request: &CollectionRequest) -> CollectionRequest {
    let mut request = request.clone();
    request.budget = registration.route.bounded(&request.budget);
    request
}

/// The baseline captures that the built-in safety policy covers.
pub(crate) fn profile_selectors() -> Vec<RecipeSelector> {
    REGISTRATIONS
        .iter()
        .filter(|registration| guarded_baseline(registration))
        .map(|registration| selector(registration.route))
        .collect()
}
fn guarded_baseline(registration: &Registration) -> bool {
    registration.purpose == RecipePurpose::Baseline && registration.is_guarded()
}
pub(crate) fn is_guarded_baseline(request: &CollectionRequest) -> bool {
    REGISTRATIONS.iter().any(|registration| guarded_baseline(registration) && accepts(registration, request))
}
pub(crate) fn profile_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> Result<Box<TelemetrySource>> {
    request.validate()?;
    let registration = REGISTRATIONS
        .iter()
        .find(|registration| guarded_baseline(registration) && accepts(registration, request))
        .ok_or_else(unsupported)?;
    open_profile(registration.route, driver, request, profile)
}

pub(crate) fn declarations() -> Vec<RecipeDescriptor> {
    REGISTRATIONS.iter().map(bind_descriptor).collect()
}

pub(super) fn collections_for(resource: &SharedResourceIdentity) -> Vec<TelemetryCollection> {
    if resource.engine != engine_ids::POSTGRES {
        return Vec::new();
    }
    let subject = CollectionSubject::Shared { resource: resource.clone() };
    REGISTRATIONS
        .iter()
        .filter(|registration| registration.subject.accepts(&subject))
        .map(|registration| collection(registration.route))
        .collect()
}

pub(crate) fn open(driver: &PostgresProvider, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    request.validate()?;
    if matches!(&request.subject, CollectionSubject::Shared { resource } if resource.engine != engine_ids::POSTGRES) {
        return Err(unsupported());
    }
    let registration =
        REGISTRATIONS.iter().find(|registration| accepts(registration, request)).ok_or_else(unsupported)?;
    let bounded = bounded_request(registration, request);
    bounded.budget.validate()?;
    open_route(registration.route, driver, &bounded)
}

fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
}

#[cfg(test)]
mod tests;

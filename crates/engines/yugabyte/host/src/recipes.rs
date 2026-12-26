//! Native YSQL declarations and dispatch use the same routes; PostgreSQL wire sharing grants no extra sources.

use crate::builtin_safety;
use crate::captures::{self, YugabytePageBinding};
use culprit_core::telemetry::*;
use culprit_model::error::{Error, ErrorCode, Result};
use culprit_protocol::{RecipePurpose, recipes::RecipeSubject};
use culprit_provider_contract::SourceProfileAdmission;
use culprit_read::{FrozenSource, SnapshotSource};

use culprit_yugabyte_provider::{
    ReadApproval, YugabyteProvider,
    recipes::{REGISTRATIONS, Registration, Route},
};

fn collection(route: Route) -> TelemetryCollection {
    match route {
        Route::Activity => TelemetryCollection::Activity,
        Route::MaintenanceProgress => TelemetryCollection::Snapshot(SnapshotDataset::MaintenanceProgress),
        Route::Operational => TelemetryCollection::Snapshot(SnapshotDataset::Operational),
        Route::Snapshot(recipe) => TelemetryCollection::Snapshot(recipe.dataset()),
    }
}
fn selector(route: Route) -> RecipeSelector {
    match route {
        Route::MaintenanceProgress => RecipeSelector::Focused(FocusedRecipeKind::MaintenanceProgress),
        _ => RecipeSelector::Collection(collection(route)),
    }
}
fn open_activity(
    driver: &YugabyteProvider,
    request: &CollectionRequest,
    approval: ReadApproval,
) -> Result<Box<TelemetrySource>> {
    let reader = driver.read_activity(&request.budget, approval);
    Ok(Box::new(FrozenSource::bind(Box::new(reader), captures::bind_yugabyte_activity, request)?))
}
fn open_route(route: Route, driver: &YugabyteProvider, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    match route {
        Route::Activity => open_activity(driver, request, ReadApproval::default()),
        Route::MaintenanceProgress => {
            let origin = captures::yugabyte_progress_origin(request)?;
            Ok(Box::new(FrozenSource::bind(
                Box::new(driver.read_progress(origin.into_owned(), &request.budget)),
                captures::bind_yugabyte_progress,
                request,
            )?))
        }
        Route::Operational => {
            let native = driver.read_operational(&request.budget);
            Ok(Box::new(SnapshotSource::new(native, captures::YugabyteOperationalBinding, request)?))
        }
        Route::Snapshot(recipe) => {
            let native = driver.read_page_stream(recipe, &request.budget);
            Ok(Box::new(SnapshotSource::new(native, YugabytePageBinding, request)?))
        }
    }
}

fn bind_descriptor(registration: &Registration) -> RecipeDescriptor {
    RecipeDescriptor {
        id: registration.id.into(),
        version: registration.version,
        late_by_seconds: 0,
        purpose: registration.purpose,
        selector: selector(registration.route),
        subjects: vec![RecipeSubject::Database],
        budget: registration.limit.clone(),
        admission: RecipeAdmission::builtin(builtin_safety::policy(registration, selector(registration.route))),
        keeps_seconds: None,
        uses: None,
    }
}
fn accepts(registration: &Registration, request: &CollectionRequest) -> bool {
    selector(registration.route).matches(request) && RecipeSubject::Database.accepts(&request.subject)
}
fn bounded_request(registration: &Registration, request: &CollectionRequest) -> CollectionRequest {
    request.within(&registration.limit)
}

pub(super) fn declarations() -> Vec<RecipeDescriptor> {
    REGISTRATIONS.iter().map(bind_descriptor).collect()
}

fn registered(request: &CollectionRequest) -> Result<&'static Registration> {
    request.validate()?;
    request.subject.require_database()?;
    REGISTRATIONS.iter().find(|registration| accepts(registration, request)).ok_or_else(unsupported)
}

pub(super) fn open(driver: &YugabyteProvider, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    let registration = registered(request)?;
    let bounded = bounded_request(registration, request);
    bounded.budget.validate()?;
    open_route(registration.route, driver, &bounded)
}

/// The baseline captures that the built-in safety policy covers.
pub(super) fn profile_selectors() -> Vec<RecipeSelector> {
    let guarded = REGISTRATIONS.iter().filter(|read| read.purpose == RecipePurpose::Baseline && read.is_guarded());
    guarded.map(|read| selector(read.route)).collect()
}

/// A read that the collector starts on its own. It binds the node that it finds to its approval before it reads there.
pub(super) fn open_approved(
    driver: &YugabyteProvider,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> Result<Box<TelemetrySource>> {
    let registration = registered(request)?;
    if bounded_request(registration, request).budget != request.budget {
        return Err(unsupported());
    }
    let releases = profile.builtin_policy().map(builtin_safety::approved_releases).transpose()?;
    let approval = ReadApproval::new(profile.open_guard(request)?, releases);
    match registration.route {
        Route::Activity => open_activity(driver, request, approval),
        Route::MaintenanceProgress | Route::Operational | Route::Snapshot(_) => Err(unsupported()),
    }
}

fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
}

#[cfg(test)]
mod tests;

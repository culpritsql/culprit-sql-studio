//! Native YSQL declarations and dispatch use the same routes; PostgreSQL wire sharing grants no extra sources.

use culprit_core::{
    read_adapter::{BoundPagedReader, SnapshotSource, YugabytePageBinding},
    telemetry::*,
};
use culprit_model::error::{Error, ErrorCode, Result};
use culprit_protocol::recipes::RecipeSubject;

use culprit_yugabyte_provider::{
    YugabyteProvider,
    recipes::{REGISTRATIONS, Registration, Route},
};

fn collection(route: Route) -> TelemetryCollection {
    match route {
        Route::Activity => TelemetryCollection::Activity,
        Route::MaintenanceProgress => TelemetryCollection::Snapshot(SnapshotDataset::MaintenanceProgress),
        Route::Operational => TelemetryCollection::Snapshot(SnapshotDataset::Operational),
        Route::Snapshot(recipe) => {
            TelemetryCollection::Snapshot(culprit_core::read_adapter::yugabyte_page_dataset(recipe))
        }
    }
}
fn selector(route: Route) -> RecipeSelector {
    match route {
        Route::MaintenanceProgress => RecipeSelector::Focused(FocusedRecipeKind::MaintenanceProgress),
        _ => RecipeSelector::Collection(collection(route)),
    }
}
fn open_route(
    route: Route,
    driver: &YugabyteProvider,
    request: &CollectionRequest,
) -> Result<Box<dyn TelemetrySource>> {
    match route {
        Route::Activity => {
            let reader = culprit_core::read_adapter::BoundFrozenReader::new(
                Box::new(driver.read_activity(&request.budget)),
                culprit_core::read_adapter::bind_yugabyte_activity,
                Into::into,
            );
            Ok(Box::new(culprit_core::read_adapter::FrozenSource::new(reader, request)?))
        }
        Route::MaintenanceProgress => {
            let origin = culprit_core::read_adapter::yugabyte_progress_origin(request)?;
            let reader = culprit_core::read_adapter::BoundFrozenReader::new(
                Box::new(driver.read_progress(origin.into_owned(), &request.budget)),
                culprit_core::read_adapter::bind_yugabyte_progress,
                Into::into,
            );
            Ok(Box::new(culprit_core::read_adapter::FrozenSource::new(reader, request)?))
        }
        Route::Operational => {
            let native = driver.read_operational(&request.budget);
            Ok(Box::new(SnapshotSource::new(
                culprit_core::read_adapter::BoundPagedReader::new(
                    native,
                    culprit_core::read_adapter::YugabyteOperationalBinding,
                ),
                request,
            )?))
        }
        Route::Snapshot(recipe) => {
            let native = driver.read_page_stream(recipe, &request.budget);
            Ok(Box::new(SnapshotSource::new(BoundPagedReader::new(native, YugabytePageBinding), request)?))
        }
    }
}

fn bind_descriptor(registration: &Registration) -> RecipeDescriptor {
    RecipeDescriptor {
        id: registration.id.into(),
        version: registration.version,
        purpose: registration.purpose,
        selector: selector(registration.route),
        subjects: vec![RecipeSubject::Database],
        budget: registration.native_budget(),
        admission: RecipeAdmission::Unqualified,
    }
}
fn accepts(registration: &Registration, request: &CollectionRequest) -> bool {
    selector(registration.route).matches(request) && RecipeSubject::Database.accepts(&request.subject)
}
fn bounded_request(registration: &Registration, request: &CollectionRequest) -> CollectionRequest {
    let mut request = request.clone();
    request.budget = request.budget.intersection(&registration.native_budget());
    request
}

pub(crate) fn declarations() -> Vec<RecipeDescriptor> {
    REGISTRATIONS.iter().map(bind_descriptor).collect()
}

pub(crate) fn open(driver: &YugabyteProvider, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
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

//! Bind the admitted activity request to the original native reader.

use super::*;
use crate::postgres::captures::bind_postgres_activity;
use culprit_model::error::{Error, ErrorCode, Result};
#[cfg(test)]
use culprit_postgres_host::native::capture::ActivityReader;
use culprit_postgres_knowledge::family::activity_point::BackendPoint;
use culprit_protocol::{activity::ActivityFrame, read_metrics::ClientReadMetrics};
use culprit_read::{FrozenSource, NativeFrozenCapture};
#[cfg(test)]
mod tests;

pub(crate) fn source(driver: &PostgresProvider, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
    if request.selection != CollectionSelection::plain_activity() {
        return Err(invalid());
    }
    let mut request = request.clone();
    request.budget = Route::Activity.bounded(&request.budget);
    let reader = driver.read_activity(request.budget.clone(), None, None);
    frozen(reader, &request)
}
pub(crate) fn profile_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    admission: &SourceProfileAdmission,
) -> Result<Box<TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
    if request.selection != CollectionSelection::plain_activity()
        || Route::Activity.bounded(&request.budget) != request.budget
    {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let profile = ReadProfile::bind(request, admission)?;
    let reader = driver.read_activity(request.budget.clone(), Some(profile.guard), profile.approved?);
    frozen(reader, request)
}
fn frozen(
    reader: impl NativeFrozenCapture<Frame = ActivityFrame<BackendPoint>, Work = ClientReadMetrics> + 'static,
    request: &CollectionRequest,
) -> Result<Box<TelemetrySource>> {
    Ok(Box::new(FrozenSource::bind(Box::new(reader), bind_postgres_activity, request)?))
}
#[cfg(test)]
pub(crate) fn fixture_source(
    io: crate::postgres::fixtures::Reader,
    request: &CollectionRequest,
) -> Box<TelemetrySource> {
    frozen(ActivityReader::fixture(io, request.budget.clone()), request).unwrap()
}

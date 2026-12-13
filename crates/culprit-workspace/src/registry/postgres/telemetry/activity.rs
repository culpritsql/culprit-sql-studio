//! Bind the admitted activity request to the original native reader.

use super::*;
use culprit_core::read_adapter::{BoundFrozenReader, FrozenSource, SourceProfileGuard, bind_postgres_activity};
use culprit_model::error::{Error, ErrorCode, Result};
pub(in crate::registry::postgres) use culprit_postgres_provider::capture::activity_budget as bounded_budget;
#[cfg(test)]
mod tests;

pub(in crate::registry::postgres) fn source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
    if request.selection != CollectionSelection::plain_activity() {
        return Err(invalid());
    }
    let mut request = request.clone();
    request.budget = bounded_budget(&request.budget);
    let reader = driver.read_activity(request.budget.clone(), None, None);
    frozen(reader, &request)
}
pub(crate) fn profile_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    admission: &SourceProfileAdmission,
) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
    if request.selection != CollectionSelection::plain_activity() || bounded_budget(&request.budget) != request.budget {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let profile = SourceProfileGuard::new(request, admission)?;
    let required_major = profile.builtin_policy().map(super::super::builtin_safety::validated_major).transpose()?;
    let reader = driver.read_activity(request.budget.clone(), Some(profile.native_guard()), required_major);
    frozen(reader, request)
}
fn frozen<R: culprit_pgwire_host::NativeRead + 'static>(
    reader: ActivityReader<R>,
    request: &CollectionRequest,
) -> Result<Box<dyn TelemetrySource>> {
    Ok(Box::new(FrozenSource::new(
        BoundFrozenReader::new(Box::new(reader), bind_postgres_activity, Into::into),
        request,
    )?))
}
#[cfg(all(test, feature = "collector"))]
pub(crate) fn fixture_source(
    io: crate::registry::postgres::fixtures::Reader,
    request: &CollectionRequest,
) -> Box<dyn TelemetrySource> {
    frozen(ActivityReader::fixture(io, request.budget.clone()), request).unwrap()
}

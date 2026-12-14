//! Selected lock closure reuses Live's native reader; healthy Activity capture never calls it.

use super::*;
#[cfg(test)]
use culprit_core::read_adapter::FrozenObservation;
use culprit_core::read_adapter::{BoundFrozenReader, FrozenSource, bind_postgres_blocking};
use culprit_model::error::Result;
#[cfg(test)]
use culprit_pgwire_host::NativeRead;
use culprit_postgres_provider::capture::BlockingRequest;
#[cfg(test)]
use culprit_postgres_provider::capture::FocusedReader;
#[cfg(test)]
use culprit_postgres_provider::native_test_support::inspection::blocking as native_capture;

pub(in crate::registry::postgres) use culprit_postgres_provider::capture::blocking_budget as bounded_budget;
pub(in crate::registry::postgres) fn source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
) -> Result<Box<dyn TelemetrySource>> {
    open(driver, request, None)
}
pub(in crate::registry::postgres) fn profile_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    admission: &SourceProfileAdmission,
) -> Result<Box<dyn TelemetrySource>> {
    if bounded_budget(&request.budget) != request.budget {
        return Err(invalid());
    }
    open(driver, request, Some(ReadProfile::bind(request, admission)?))
}
fn open(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    profile: Option<ReadProfile>,
) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
    let mut request = request.clone();
    request.budget = bounded_budget(&request.budget);
    let (guard, required_major) = ReadProfile::into_reader(profile);
    let reader = driver.read_focused(selected(&request)?, request.budget.clone(), guard, required_major);
    Ok(Box::new(FrozenSource::new(BoundFrozenReader::new(Box::new(reader), bind_postgres_blocking), &request)?))
}
fn selected(request: &CollectionRequest) -> Result<BlockingRequest> {
    let CollectionSelection::Activity { focus: Some(focus) } = &request.selection else {
        return Err(invalid());
    };
    if focus.target.engine() != culprit_portable_roster::engine_ids::POSTGRES {
        return Err(invalid());
    }
    culprit_postgres_provider::capture::blocking_pid(&focus.original.key.session.id)?;
    Ok(BlockingRequest {
        origin: focus.request_origin().into_owned(),
        original_database_oid: SessionNativeContext::client_database_oid(&focus.original).map(str::to_owned),
    })
}
#[cfg(test)]
async fn capture<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    request: &CollectionRequest,
) -> Result<FrozenObservation> {
    capture_with_profile(
        reader,
        host,
        port,
        request,
        None,
        culprit_postgres_provider::native_test_support::inspection::owner().grammar(),
    )
    .await
}
#[cfg(test)]
async fn capture_with_profile<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    request: &CollectionRequest,
    profile: Option<&ReadProfile>,
    grammar: &culprit_model::dialect::grammar::GrammarProfile,
) -> Result<FrozenObservation> {
    if let Some(profile) = profile {
        profile.guard.ensure_active()?;
    }
    request.validate()?;
    let CollectionSelection::Activity { focus: Some(focus) } = &request.selection else {
        return Err(invalid());
    };
    let selection = native_capture::BlockingSelection {
        origin: focus.request_origin(),
        original_database_oid: SessionNativeContext::client_database_oid(&focus.original),
        budget: &request.budget,
        grammar,
    };
    let (guard, required_major) = ReadProfile::into_reader(profile.cloned());
    let read = native_capture::capture(
        reader,
        host,
        port,
        selection,
        guard.as_ref().map(|guard| guard as &dyn culprit_protocol::text_query::ReadBinding),
        required_major,
    )
    .await?;
    culprit_core::read_adapter::bind_postgres_blocking(read, request)
}
#[cfg(test)]
mod tests;

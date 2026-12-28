//! Selected lock closure reuses Live's native reader; healthy Activity capture never calls it.

use super::*;
use crate::postgres::captures::bind_postgres_blocking;
#[cfg(test)]
use culprit_core::read_adapter::FrozenObservation;
use culprit_model::error::Result;
#[cfg(test)]
use culprit_pgwire_host::NativeRead;
use culprit_postgres_host::native::capture::BlockingRequest;
#[cfg(test)]
use culprit_postgres_host::native::capture::FocusedReader;
use culprit_postgres_knowledge::family::activity_point::BackendSample;
#[cfg(test)]
use culprit_postgres_provider::native_test_support::inspection::blocking as native_capture;
use culprit_protocol::own_rows::Lends;
use culprit_read::FrozenSource;

pub(crate) fn source(driver: &PostgresProvider, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    open(driver, request, None)
}
pub(crate) fn profile_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    admission: &SourceProfileAdmission,
) -> Result<Box<TelemetrySource>> {
    if Route::Blocking.bounded(&request.budget) != request.budget {
        return Err(invalid());
    }
    open(driver, request, Some(ReadProfile::bind(request, admission)?))
}
fn open(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    profile: Option<ReadProfile>,
) -> Result<Box<TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
    let mut request = request.clone();
    request.budget = Route::Blocking.bounded(&request.budget);
    let (guard, approved) = ReadProfile::into_reader(profile);
    let reader = driver.read_focused(selected(&request)?, request.budget.clone(), guard, approved);
    Ok(Box::new(FrozenSource::bind(Box::new(reader), bind_postgres_blocking, &request)?))
}
fn selected(request: &CollectionRequest) -> Result<BlockingRequest> {
    let CollectionSelection::Activity { focus: Some(focus), .. } = &request.selection else {
        return Err(invalid());
    };
    if focus.target.engine() != culprit_portable_roster::engine_ids::POSTGRES {
        return Err(invalid());
    }
    culprit_postgres_host::native::capture::blocking_pid(&focus.original.key.session.id)?;
    Ok(BlockingRequest {
        origin: focus.request_origin().into_owned(),
        original_database_oid: client_database_oid(&focus.original).map(str::to_owned),
    })
}
/// The database that the client of this session is connected to.
fn client_database_oid(actor: &ActivityObservation) -> Option<&str> {
    let backend: &BackendSample = actor.session_context.as_deref()?.native.as_deref()?.lend()?;
    backend.client_database_oid()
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
    let CollectionSelection::Activity { focus: Some(focus), .. } = &request.selection else {
        return Err(invalid());
    };
    let selection = native_capture::BlockingSelection {
        origin: focus.request_origin(),
        original_database_oid: client_database_oid(&focus.original),
        budget: &request.budget,
        grammar,
    };
    let (guard, approved) = ReadProfile::into_reader(profile.cloned());
    let read = native_capture::capture(
        reader,
        host,
        port,
        selection,
        guard.as_ref().map(|guard| guard as &dyn culprit_protocol::text_query::ReadBinding),
        approved,
    )
    .await?;
    crate::postgres::captures::bind_postgres_blocking(read, request)
}
#[cfg(test)]
mod tests;

//! One selected readonly request uses the existing held connection, recovery decoder and native bounds.

use super::*;
use culprit_core::read_adapter::{BoundFrozenReader, FrozenSource, SourceProfileGuard, bind_postgres_recovery};
use culprit_model::error::Result;
#[cfg(test)]
use culprit_pgwire_host::read::QueryRead;
#[cfg(test)]
use culprit_postgres_provider::capture::FocusedReader;
use culprit_postgres_provider::capture::RecoveryRequest;
pub(in crate::registry::postgres) use culprit_postgres_provider::capture::readable_secondary_recovery_budget as bounded_budget;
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
    open(driver, request, Some(SourceProfileGuard::new(request, admission)?))
}
fn selection(request: &CollectionRequest) -> Result<(&SourceReadFocus, &SourceReadExecutionScope)> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else {
        return Err(invalid());
    };
    let original = focus.readable_secondary_request().ok_or_else(invalid)?;
    if original.target.engine() != culprit_portable_roster::engine_ids::POSTGRES
        || !execution.accepts_question(focus.question)
        || execution.database_writable() != Some(false)
        || !execution.matches_target(&focus.target)
    {
        return Err(invalid());
    }
    original
        .original
        .key
        .session
        .id
        .parse::<i32>()
        .ok()
        .filter(|id| *id > 0 && id.to_string() == original.original.key.session.id)
        .ok_or_else(invalid)?;
    Ok((focus, execution))
}
fn open(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    profile: Option<SourceProfileGuard>,
) -> Result<Box<dyn TelemetrySource>> {
    let mut request = request.clone();
    request.budget = bounded_budget(&request.budget);
    request.budget.validate()?;
    let reader = driver.read_focused(
        selected(&request)?,
        request.budget.clone(),
        profile.as_ref().map(SourceProfileGuard::native_guard),
        super::required_major(profile.as_ref()),
    );
    Ok(Box::new(FrozenSource::new(
        BoundFrozenReader::new(Box::new(reader), bind_postgres_recovery, Into::into),
        &request,
    )?))
}
fn selected(request: &CollectionRequest) -> Result<RecoveryRequest> {
    let (focus, execution) = selection(request)?;
    let original = focus.readable_secondary_request().ok_or_else(invalid)?;
    let SourceReadExecutionScope::Local(execution) = execution else {
        return Err(invalid());
    };
    Ok(RecoveryRequest { origin: original.request_origin().into_owned(), execution: execution.clone() })
}
#[cfg(test)]
mod tests;

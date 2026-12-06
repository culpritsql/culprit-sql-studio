//! One selected readonly request uses the existing held connection, recovery decoder and native bounds.
use super::focused::{FocusedReader, RecoveryRequest};
use super::*;
#[cfg(test)]
use crate::read::QueryRead;
use culprit_core::read_adapter::{BoundFrozenReader, FrozenSource, SourceProfileGuard, bind_postgres_recovery};
const MAX_QUERIES: u32 = 9; // metadata/member2 + actor1 + endpoint2 + actor1 + final metadata/member2 + SET1
const STATEMENT_TIMEOUT_MS: u32 = 1000;
const TOTAL_TIMEOUT_MS: u32 = 5000;
const MAX_TOTAL_BYTES: u32 = 256 * 1024;
const MAX_PAGE_BYTES: u32 = 64 * 1024;
const MAX_RECORDS: u32 = 1;
pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut value = requested.clone();
    value.max_queries = value.max_queries.min(MAX_QUERIES);
    value.max_snapshot_rows = value.max_snapshot_rows.min(MAX_RECORDS);
    value.page_rows = value.page_rows.min(MAX_RECORDS);
    value.statement_timeout_ms = value.statement_timeout_ms.min(STATEMENT_TIMEOUT_MS);
    value.total_timeout_ms = value.total_timeout_ms.min(TOTAL_TIMEOUT_MS);
    value.total_bytes = value.total_bytes.min(MAX_TOTAL_BYTES);
    value.page_bytes = value.page_bytes.min(MAX_PAGE_BYTES).min(value.total_bytes);
    value
}
pub(super) fn source(connector: Connector, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
    open(connector, request, None)
}
pub(super) fn profile_source(
    connector: Connector,
    request: &CollectionRequest,
    admission: &SourceProfileAdmission,
) -> Result<Box<dyn TelemetrySource>> {
    if bounded_budget(&request.budget) != request.budget {
        return Err(native::invalid());
    }
    open(connector, request, Some(SourceProfileGuard::new(request, admission)?))
}
fn selection(request: &CollectionRequest) -> Result<(&SourceReadFocus, &SourceReadExecutionScope)> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else {
        return Err(native::invalid());
    };
    let original = focus.readable_secondary_request().ok_or_else(native::invalid)?;
    if original.target.engine() != culprit_core::engine_ids::POSTGRES
        || !execution.accepts_question(focus.question)
        || execution.database_writable() != Some(false)
        || !execution.matches_target(&focus.target)
    {
        return Err(native::invalid());
    }
    original
        .original
        .key
        .session
        .id
        .parse::<i32>()
        .ok()
        .filter(|id| *id > 0 && id.to_string() == original.original.key.session.id)
        .ok_or_else(native::invalid)?;
    Ok((focus, execution))
}
fn open(
    connector: Connector,
    request: &CollectionRequest,
    profile: Option<SourceProfileGuard>,
) -> Result<Box<dyn TelemetrySource>> {
    let mut request = request.clone();
    request.budget = bounded_budget(&request.budget);
    request.budget.validate()?;
    let reader = FocusedReader::new(
        connector,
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
    let original = focus.readable_secondary_request().ok_or_else(native::invalid)?;
    let SourceReadExecutionScope::Local(execution) = execution else {
        return Err(native::invalid());
    };
    Ok(RecoveryRequest { origin: original.request_origin().into_owned(), execution: execution.clone() })
}
#[cfg(test)]
mod tests;

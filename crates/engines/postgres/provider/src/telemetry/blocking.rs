//! Selected lock closure reuses Live's native reader; healthy Activity capture never calls it.
use super::focused::{BlockingRequest, FocusedReader};
use super::*;
use crate::native::activity::blocking::capture as native_capture;
use crate::read::NativeRead;
#[cfg(test)]
use culprit_core::read_adapter::FrozenObservation;
use culprit_core::read_adapter::{BoundFrozenReader, FrozenSource, SourceProfileGuard, bind_postgres_blocking};

// Setup, two database/member bounds, two actor reads, eight paired closure reads, resources and selected SQL.
const MAX_BLOCKING_QUERIES: u32 = 25;
const MAX_BLOCKING_BYTES: u32 = 1024 * 1024;

const STATEMENT_TIMEOUT_MS: u32 = 1_000;
const TOTAL_TIMEOUT_MS: u32 = 5_000;

pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_queries = budget.max_queries.min(MAX_BLOCKING_QUERIES);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_BLOCKING_PARTICIPANTS);
    budget.page_rows = budget.page_rows.min(MAX_BLOCKING_PARTICIPANTS);
    budget.total_bytes = budget.total_bytes.min(MAX_BLOCKING_BYTES);
    budget.page_bytes = budget.page_bytes.min(budget.total_bytes);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(STATEMENT_TIMEOUT_MS);
    budget.total_timeout_ms = budget.total_timeout_ms.min(TOTAL_TIMEOUT_MS);
    budget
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
fn open(
    connector: Connector,
    request: &CollectionRequest,
    profile: Option<SourceProfileGuard>,
) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
    let mut request = request.clone();
    request.budget = bounded_budget(&request.budget);
    let reader = FocusedReader::new(
        connector,
        selected(&request)?,
        request.budget.clone(),
        profile.as_ref().map(SourceProfileGuard::native_guard),
        super::required_major(profile.as_ref()),
    );
    Ok(Box::new(FrozenSource::new(
        BoundFrozenReader::new(Box::new(reader), bind_postgres_blocking, Into::into),
        &request,
    )?))
}
fn selected(request: &CollectionRequest) -> Result<BlockingRequest> {
    let CollectionSelection::Activity { focus: Some(focus) } = &request.selection else {
        return Err(native::invalid());
    };
    if focus.target.engine() != culprit_postgres_knowledge::ID {
        return Err(native::invalid());
    }
    native_capture::pid(&focus.original.key.session.id)?;
    Ok(BlockingRequest {
        origin: focus.request_origin().into_owned(),
        original_database_oid: PostgresSessionContext::client_database_oid(&focus.original).map(str::to_owned),
    })
}
#[cfg(test)]
async fn capture<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    request: &CollectionRequest,
) -> Result<FrozenObservation> {
    capture_with_profile(reader, host, port, request, None, crate::fixture_owner().grammar()).await
}
#[cfg(test)]
async fn capture_with_profile<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    request: &CollectionRequest,
    profile: Option<&culprit_core::read_adapter::SourceProfileGuard>,
    grammar: &culprit_core::dialect::GrammarProfile,
) -> Result<FrozenObservation> {
    if let Some(profile) = profile {
        profile.ensure_active()?;
    }
    request.validate()?;
    let CollectionSelection::Activity { focus: Some(focus) } = &request.selection else {
        return Err(native::invalid());
    };
    let selection = native_capture::BlockingSelection {
        origin: focus.request_origin(),
        original_database_oid: PostgresSessionContext::client_database_oid(&focus.original),
        budget: &request.budget,
        grammar,
    };
    let guard = profile.map(culprit_core::read_adapter::SourceProfileGuard::native_guard);
    let required_major =
        profile.and_then(|profile| profile.builtin_policy()).map(crate::builtin_safety::validated_major).transpose();
    let read = native_capture::capture(reader, host, port, selection, guard.as_ref(), required_major).await?;
    culprit_core::read_adapter::bind_postgres_blocking(read, request)
}
#[cfg(test)]
mod tests;

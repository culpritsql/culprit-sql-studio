//! One selected readonly request uses the existing held connection, recovery decoder and native bounds.
use super::*;
#[cfg(test)]
use crate::read::QueryRead;
use culprit_core::read_adapter::{FrozenObservation, FrozenSource, ObservationReader, SourceProfileGuard};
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
    selection(request)?;
    let mut request = request.clone();
    request.budget = bounded_budget(&request.budget);
    request.budget.validate()?;
    let mut io = ReadSession::new(connector.clone(), request.budget.clone());
    if let Some(profile) = &profile {
        io = io.with_profile(profile.native_guard());
    }
    Ok(Box::new(FrozenSource::new(
        Reader { io, host: connector.host.clone(), port: connector.port, profile, verified: None, generation: None },
        &request,
    )?))
}
struct Reader<R = ReadSession> {
    io: R,
    host: String,
    port: u16,
    profile: Option<SourceProfileGuard>,
    verified: Option<CollectionDescription>,
    generation: Option<u64>,
}
#[async_trait::async_trait]
impl<R: NativeRead> ObservationReader for Reader<R> {
    async fn observe(&mut self, request: &CollectionRequest) -> Result<FrozenObservation> {
        let observation =
            Box::pin(capture(&mut self.io, &self.host, self.port, request, self.profile.as_ref())).await?;
        self.generation = self.io.connection_generation();
        self.verified = Some(observation.description.clone());
        Ok(observation)
    }
    async fn verify(&mut self, source: &CollectionDescription) -> Result<bool> {
        if let Some(profile) = &self.profile {
            profile.verify_final(
                source.observation.execution_context().ok_or_else(native::invalid)?,
                self.io.connection_generation(),
            )?;
        }
        Ok(self.verified.as_ref() == Some(source)
            && self.generation.is_some()
            && self.generation == self.io.connection_generation())
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.io.metrics().map(Into::into)
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
async fn capture<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    request: &CollectionRequest,
    profile: Option<&SourceProfileGuard>,
) -> Result<FrozenObservation> {
    let (focus, execution) = selection(request)?;
    let original = focus.readable_secondary_request().ok_or_else(native::invalid)?;
    let SourceReadExecutionScope::Local(execution) = execution else {
        return Err(native::invalid());
    };
    let selection = native::readable_secondary_recovery::acquire::RecoverySelection {
        execution,
        original: original.request_origin(),
        budget: &request.budget,
    };
    let guard = profile.map(SourceProfileGuard::native_guard);
    let required_major =
        profile.and_then(SourceProfileGuard::builtin_policy).map(crate::builtin_safety::validated_major).transpose();
    let read = Box::pin(native::readable_secondary_recovery::acquire::capture(
        reader,
        host,
        port,
        selection,
        guard.as_ref(),
        required_major,
    ))
    .await?;
    culprit_core::read_adapter::bind_postgres_recovery(read, request)
}
#[cfg(test)]
mod tests;

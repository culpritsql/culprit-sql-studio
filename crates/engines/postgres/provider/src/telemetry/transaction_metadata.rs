//! An explicit source question pays one held bounded acquisition; ordinary Activity never calls this reader.
use super::*;
use culprit_core::read_adapter::{FrozenObservation, FrozenSource, ObservationReader};
use culprit_core::telemetry::PostgresDataset;
use culprit_core::telemetry::PostgresQuestion;

const MAX_QUERIES: u32 = 12;
const MAX_BYTES: u32 = 1024 * 1024;

const STATEMENT_TIMEOUT_MS: u32 = 1000;
const TOTAL_TIMEOUT_MS: u32 = 5000;
pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_queries = budget.max_queries.min(MAX_QUERIES);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_TRANSACTION_METADATA_BACKENDS as u32);
    budget.page_rows = budget.page_rows.min(budget.max_snapshot_rows);
    budget.total_bytes = budget.total_bytes.min(MAX_BYTES);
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
    open(connector, request, Some(culprit_core::read_adapter::SourceProfileGuard::new(request, admission)?))
}
fn open(
    connector: Connector,
    request: &CollectionRequest,
    profile: Option<culprit_core::read_adapter::SourceProfileGuard>,
) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
    let (focus, _) = question(request)?;
    participant(focus)?;
    let mut request = request.clone();
    request.budget = bounded_budget(&request.budget);
    let mut io = ReadSession::new(connector.clone(), request.budget.clone());
    if let Some(guard) = &profile {
        io = io.with_profile(guard.native_guard());
    }
    let reader = Reader {
        grammar: connector.owner().grammar(),
        host: connector.host,
        port: connector.port,
        io,
        verified: None,
        generation: None,
    };
    let frozen = FrozenSource::new(reader, &request)?;
    Ok(match profile {
        Some(guard) => Box::new(culprit_core::read_adapter::GuardedTelemetrySource::new(frozen, guard)),
        None => Box::new(frozen),
    })
}
struct Reader<R = ReadSession> {
    grammar: &'static culprit_core::dialect::GrammarProfile,
    io: R,
    host: String,
    port: u16,
    verified: Option<CollectionDescription>,
    generation: Option<u64>,
}
#[async_trait::async_trait]
impl<R: NativeRead> ObservationReader for Reader<R> {
    async fn observe(&mut self, request: &CollectionRequest) -> Result<FrozenObservation> {
        let observation =
            Box::pin(capture_with_grammar(&mut self.io, &self.host, self.port, request, self.grammar)).await?;
        self.generation = self.io.connection_generation();
        self.verified = Some(observation.description.clone());
        Ok(observation)
    }
    async fn verify(&mut self, source: &CollectionDescription) -> Result<bool> {
        Ok(self.verified.as_ref() == Some(source)
            && self.generation.is_some()
            && self.io.connection_generation() == self.generation)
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
fn question(request: &CollectionRequest) -> Result<(&SourceReadFocus, &SourceReadExecutionScope)> {
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else {
        return Err(native::invalid());
    };
    if focus.question != SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata)
        || focus.target.engine() != culprit_core::engine_ids::POSTGRES
        || !execution.accepts_question(focus.question)
        || !execution.matches_target(&focus.target)
    {
        return Err(native::invalid());
    }
    Ok((focus, execution))
}
fn participant(focus: &SourceReadFocus) -> Result<(&ActivityKey, &NativeIdentity)> {
    let (key, statement_identity, _) = focus.transaction_metadata_participant().ok_or_else(native::invalid)?;
    let pid = key.session.id.parse::<u32>().map_err(|_| native::invalid())?;
    if pid == 0 || pid > i32::MAX as u32 || pid.to_string() != key.session.id {
        return Err(native::invalid());
    }
    Ok((key, statement_identity))
}
async fn capture_with_grammar<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    request: &CollectionRequest,
    grammar: &culprit_core::dialect::GrammarProfile,
) -> Result<FrozenObservation> {
    let (focus, execution) = question(request)?;
    let (key, statement) = participant(focus)?;
    let SourceReadExecutionScope::Local(execution) = execution else {
        return Err(native::invalid());
    };
    let continuation = match &focus.prerequisite {
        SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataContinuation {
            continuation,
        }) => Some((continuation.request.original_observed_at.as_str(), continuation.mechanism.class())),
        _ => None,
    };
    let selection = native::transaction_metadata::TransactionSelection { execution, key, statement, continuation };
    let read = Box::pin(native::transaction_metadata::capture(reader, host, port, selection, &request.budget, grammar))
        .await?;
    culprit_core::read_adapter::bind_postgres_transaction(read, request)
}
#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "native-test-support"))]
mod native_tests;

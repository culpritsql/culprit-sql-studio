//! An explicit source question pays one held bounded acquisition; ordinary Activity never calls this reader.

use super::*;
#[cfg(test)]
use culprit_core::read_adapter::FrozenObservation;
use culprit_core::read_adapter::{BoundFrozenReader, FrozenSource, SourceProfileGuard, bind_postgres_transaction};
use culprit_model::{ActivityKey, error::Result, identity::NativeIdentity};
use culprit_postgres_portable::capture::PostgresQuestion;
#[cfg(test)]
use culprit_postgres_provider::capture::FocusedReader;
use culprit_postgres_provider::capture::TransactionRequest;

pub(in crate::registry::postgres) use culprit_postgres_provider::capture::transaction_metadata_budget as bounded_budget;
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
fn open(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    profile: Option<SourceProfileGuard>,
) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
    let mut request = request.clone();
    request.budget = bounded_budget(&request.budget);
    let reader = driver.read_focused(
        selected(&request)?,
        request.budget.clone(),
        profile.as_ref().map(SourceProfileGuard::native_guard),
        Ok(None),
    );
    let frozen =
        FrozenSource::new(BoundFrozenReader::new(Box::new(reader), bind_postgres_transaction, Into::into), &request)?;
    Ok(match profile {
        Some(guard) => Box::new(culprit_core::read_adapter::GuardedTelemetrySource::new(frozen, guard)),
        None => Box::new(frozen),
    })
}
fn question(request: &CollectionRequest) -> Result<(&SourceReadFocus, &SourceReadExecutionScope)> {
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else {
        return Err(invalid());
    };
    if focus.question != SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata)
        || focus.target.engine() != culprit_portable_roster::engine_ids::POSTGRES
        || !execution.accepts_question(focus.question)
        || !execution.matches_target(&focus.target)
    {
        return Err(invalid());
    }
    Ok((focus, execution))
}
fn participant(focus: &SourceReadFocus) -> Result<(&ActivityKey, &NativeIdentity)> {
    let (key, statement_identity, _) = focus.transaction_metadata_participant().ok_or_else(invalid)?;
    let pid = key.session.id.parse::<u32>().map_err(|_| invalid())?;
    if pid == 0 || pid > i32::MAX as u32 || pid.to_string() != key.session.id {
        return Err(invalid());
    }
    Ok((key, statement_identity))
}
fn selected(request: &CollectionRequest) -> Result<TransactionRequest> {
    let (focus, execution) = question(request)?;
    let (key, statement) = participant(focus)?;
    let SourceReadExecutionScope::Local(execution) = execution else {
        return Err(invalid());
    };
    let continuation = match &focus.prerequisite {
        SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataContinuation {
            continuation,
        }) => Some((continuation.request.original_observed_at.clone(), continuation.mechanism.class())),
        _ => None,
    };
    Ok(TransactionRequest {
        execution: execution.clone(),
        key: key.clone(),
        statement: statement.clone(),
        continuation,
    })
}
#[cfg(test)]
async fn capture_with_grammar<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    request: &CollectionRequest,
    grammar: &culprit_model::dialect::grammar::GrammarProfile,
) -> Result<FrozenObservation> {
    let (focus, execution) = question(request)?;
    let (key, statement) = participant(focus)?;
    let SourceReadExecutionScope::Local(execution) = execution else {
        return Err(invalid());
    };
    let continuation = match &focus.prerequisite {
        SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataContinuation {
            continuation,
        }) => Some((continuation.request.original_observed_at.as_str(), continuation.mechanism.class())),
        _ => None,
    };
    let selection = inspection::transaction::TransactionSelection { execution, key, statement, continuation };
    let read =
        Box::pin(inspection::transaction::capture(reader, host, port, selection, &request.budget, grammar)).await?;
    culprit_core::read_adapter::bind_postgres_transaction(read, request)
}
#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "postgres-native-tests"))]
mod native_tests;

//! An explicit source question pays one held bounded acquisition; ordinary Activity never calls this reader.

use super::*;
use crate::postgres::captures::bind_postgres_transaction;
#[cfg(test)]
use culprit_core::read_adapter::FrozenObservation;
use culprit_model::{ActivityKey, error::Result, identity::NativeIdentity};
use culprit_postgres_host::native::capture::TransactionRequest;
#[cfg(test)]
use culprit_postgres_host::native::capture::{FocusedReader, ReadEndpoint};
use culprit_postgres_knowledge::source_question::PostgresPrerequisite;
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_read::{FrozenSource, bind_profiled_source};

pub(crate) fn source(driver: &PostgresProvider, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    open(driver, request, None)
}
pub(crate) fn profile_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    admission: &SourceProfileAdmission,
) -> Result<Box<TelemetrySource>> {
    if Route::TransactionMetadata.bounded(&request.budget) != request.budget {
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
    request.budget = Route::TransactionMetadata.bounded(&request.budget);
    let (guard, approved) = ReadProfile::into_reader(profile);
    let reader = driver.read_focused(selected(&request)?, request.budget.clone(), guard.clone(), approved);
    let frozen = FrozenSource::bind(Box::new(reader), bind_postgres_transaction, &request)?;
    Ok(bind_profiled_source(frozen, guard))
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
    let SourceReadPrerequisite::Postgres(proof) = &focus.prerequisite else { return Err(invalid()) };
    let (key, statement_identity, _) = proof.participant().ok_or_else(invalid)?;
    let pid = key.session.id.parse::<u32>().map_err(|_| invalid())?;
    if pid == 0 || pid > i32::MAX as u32 || pid.to_string() != key.session.id {
        return Err(invalid());
    }
    Ok((key, statement_identity.ok_or_else(invalid)?))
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
    grammar: &'static culprit_model::dialect::grammar::GrammarProfile,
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
    let endpoint =
        ReadEndpoint { host: host.into(), port, grammar, budget: request.budget.clone(), approved: Ok(None) };
    let read = Box::pin(inspection::transaction::capture(reader, selection, &endpoint)).await?;
    crate::postgres::captures::bind_postgres_transaction(read, request)
}
#[cfg(test)]
mod tests;

#[cfg(test)]
mod native_tests;

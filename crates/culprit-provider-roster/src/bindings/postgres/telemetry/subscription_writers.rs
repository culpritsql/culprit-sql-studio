//! An incident about a stopped subscription asks who else writes to its tables. No schedule sends this.
use super::*;
use crate::postgres::captures::{SUBSCRIPTION_WRITERS, bind_postgres_subscription_writers};
use culprit_postgres_host::native::capture::SubscriptionRequest;
use culprit_read::{FrozenSource, bind_profiled_source};

pub(crate) fn source(driver: &PostgresProvider, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    open(driver, request, None)
}

pub(crate) fn profile_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    admission: &SourceProfileAdmission,
) -> Result<Box<TelemetrySource>> {
    if Route::SubscriptionWriters.bounded(&request.budget) != request.budget {
        return Err(invalid());
    }
    open(driver, request, Some(ReadProfile::bind(request, admission)?))
}

fn open(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    profile: Option<ReadProfile>,
) -> Result<Box<TelemetrySource>> {
    let asked = selected(request)?;
    let mut request = request.clone();
    request.budget = Route::SubscriptionWriters.bounded(&request.budget);
    let (guard, approved) = ReadProfile::into_reader(profile);
    let reader = driver.read_focused(asked, request.budget.clone(), guard.clone(), approved);
    let frozen = FrozenSource::bind(Box::new(reader), bind_postgres_subscription_writers, &request)?;
    Ok(bind_profiled_source(frozen, guard))
}

/// The subscription that the incident is about, on the server that said so.
fn selected(request: &CollectionRequest) -> Result<SubscriptionRequest> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else { return Err(invalid()) };
    let SourceReadPrerequisite::Postgres(proof) = &focus.prerequisite else { return Err(invalid()) };
    let is_asked = focus.question == SUBSCRIPTION_WRITERS
        && execution.accepts_question(focus.question)
        && execution.matches_target(&focus.target);
    let SourceReadExecutionScope::Local(execution) = execution.as_ref() else { return Err(invalid()) };
    let subscription = proof.stopped_subscription().filter(|_| is_asked).ok_or_else(invalid)?;
    Ok(SubscriptionRequest { execution: execution.clone(), subscription: subscription.clone() })
}

#[cfg(test)]
pub(crate) mod tests;

//! Bind the answer about a stopped subscription to the question that asked for it.
use culprit_core::{
    adapter_capture::{engine_sample, read_description},
    read_adapter::FrozenObservation,
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_postgres_knowledge::{
    facts::PostgresFact,
    subscription_writers::{SUBSCRIPTION_WRITERS_SOURCE, SubscriptionWritersRead},
};
use culprit_postgres_portable::capture::PostgresQuestion;

pub(crate) const SUBSCRIPTION_WRITERS: SourceReadQuestion =
    SourceReadQuestion::Postgres(PostgresQuestion::SubscriptionWriters);

pub fn bind_postgres_subscription_writers(
    read: SubscriptionWritersRead,
    request: &CollectionRequest,
) -> Result<FrozenObservation> {
    let SubscriptionWritersRead { context, writers, coverage } = read;
    let focus = request.selection.captured_read(&context, None)?;
    let description = read_description(focus, SUBSCRIPTION_WRITERS, context, coverage)?;
    let key = writers.key()?;
    let row = engine_sample(SUBSCRIPTION_WRITERS_SOURCE, key, PostgresFact::SubscriptionWriters(Box::new(writers)))?;
    Ok(FrozenObservation { description, records: vec![TelemetryRecord::Operational(row)] })
}

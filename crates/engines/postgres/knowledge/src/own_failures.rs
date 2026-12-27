//! The failures in PostgreSQL's server log.

use crate::{facts::PostgresFact, native_failures::log::PostgresLogFailureObservation};
use culprit_model::native_failures::NativeFailureBatch;
use culprit_protocol::{CollectionTarget, own_failures::OwnFailures};

impl<Observed, Focus, Actor, Original, Conflicts, Replay> OwnFailures
    for PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>
{
    type Event = PostgresLogFailureObservation;

    fn recorded_on(target: &CollectionTarget, _: &str) -> bool {
        matches!(target, CollectionTarget::Shared(_))
    }

    fn event(&self) -> Option<&PostgresLogFailureObservation> {
        let Self::PostgresLog(row) = self else { return None };
        Some(row)
    }

    fn of_batch(failures: NativeFailureBatch<PostgresLogFailureObservation>) -> Self {
        Self::LogFailures(Box::new(failures))
    }
}

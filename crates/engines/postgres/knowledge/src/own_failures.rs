//! The failures in PostgreSQL's server log.

use crate::{facts::PostgresFact, native_failures::PostgresLogFailureObservation};
use culprit_model::native_failures::NativeFailureBatch;
use culprit_protocol::own_failures::OwnFailures;

impl<Observed, Focus, Actor, Original, Conflicts, Replay> OwnFailures
    for PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>
{
    type Event = PostgresLogFailureObservation;

    fn event(&self) -> Option<&PostgresLogFailureObservation> {
        let Self::PostgresLog(row) = self else { return None };
        Some(row)
    }

    fn of_batch(failures: NativeFailureBatch<PostgresLogFailureObservation>) -> Self {
        Self::LogFailures(Box::new(failures))
    }
}

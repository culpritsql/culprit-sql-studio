//! The failures that SQL Server records as Extended Events.

use crate::{
    facts::MssqlFact,
    native_failures::extended_events::{MssqlExtendedEventObservation, owns_database_events},
};
use culprit_model::native_failures::{NativeFailureBatch, NativeFailureEvent};
use culprit_protocol::{CollectionTarget, own_failures::OwnFailures};

impl<Request, Source, Row> OwnFailures for MssqlFact<Request, Source, Row> {
    type Event = MssqlExtendedEventObservation;

    fn recorded_on(target: &CollectionTarget, source: &str) -> bool {
        match target {
            CollectionTarget::Shared(resource) => resource.kind == Self::Event::LOGGED_BY,
            CollectionTarget::Database(database) => owns_database_events(database, source),
            CollectionTarget::ConfiguredConnection(_) => false,
        }
    }

    fn event(&self) -> Option<&MssqlExtendedEventObservation> {
        let Self::MssqlExtendedEvent(event) = self else { return None };
        Some(event)
    }

    fn of_batch(failures: NativeFailureBatch<MssqlExtendedEventObservation>) -> Self {
        Self::ExtendedEvents(Box::new(failures))
    }
}

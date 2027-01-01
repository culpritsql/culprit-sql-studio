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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_failures::extended_events::{MSSQL_DATABASE_EVENTS_SOURCE, MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE};
    use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};

    /// An incident about a failure looks for it in these captures only. A pool has no events of its own, and the events of a
    /// server don't belong to one of its databases.
    #[test]
    fn only_a_server_and_the_events_of_a_database_can_hold_its_failures() {
        let shared = |kind| {
            CollectionTarget::Shared(SharedResourceIdentity {
                engine: crate::ID,
                kind,
                namespace: NativeIdentity::new("server"),
                native: NativeIdentity::new("one"),
            })
        };
        let database = || DatabaseIdentity::server(crate::ID, "orders", "db.example.test", 1433, None).into();
        for (target, source, holds) in [
            (shared(SharedResourceKind::Instance), MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE, true),
            (shared(SharedResourceKind::Pool), MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE, false),
            (database(), MSSQL_DATABASE_EVENTS_SOURCE, true),
            (database(), MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE, false),
        ] {
            assert_eq!(MssqlFact::<(), (), ()>::recorded_on(&target, source), holds, "{source} of {target:?}");
        }
    }
}

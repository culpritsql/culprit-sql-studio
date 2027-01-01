//! The failures that an engine writes into its log, as a saved capture holds them.
//!
//! The host proves which log was read, when and how far, and that every row belongs to that read. The engine says what
//! one row is, and where such a log can come from.

use crate::{CollectionTarget, own_rows::FactOwner};
use culprit_model::native_failures::{NativeFailureBatch, NativeFailureEvent};

pub trait OwnFailures: FactOwner {
    type Event: NativeFailureEvent + Clone + 'static;

    /// Whether a capture of this target from this source can hold them. An engine says it if not only the log of a server
    /// can.
    fn recorded_on(target: &CollectionTarget, _source: &str) -> bool {
        matches!(target, CollectionTarget::Shared(resource) if resource.kind == Self::Event::LOGGED_BY)
    }
    /// The failure, if this fact is one row of the log.
    fn event(&self) -> Option<&Self::Event>;
    /// The rows of one read as one fact.
    fn of_batch(failures: NativeFailureBatch<Self::Event>) -> Self;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::own_rows::MemberReads;
    use culprit_model::{
        DatabaseIdentity, EngineId, EngineOwners, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    };
    use std::convert::Infallible;

    const ENGINE: EngineId = EngineId::from_static("fixture");

    #[derive(Clone, EngineOwners)]
    #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = ENGINE)]
    struct Failure;

    impl NativeFailureEvent for Failure {
        const LOGGED_BY: SharedResourceKind = SharedResourceKind::Node;

        fn position(&self) -> u32 {
            0
        }
        fn valid_event(&self) -> bool {
            true
        }
        fn redact_event(&mut self) {}
    }

    struct Fact;

    impl FactOwner for Fact {
        type Dataset = ();
        type Question = Infallible;
        const MEMBER_READS: Option<MemberReads<()>> = None;
    }

    impl OwnFailures for Fact {
        type Event = Failure;

        fn event(&self) -> Option<&Failure> {
            None
        }
        fn of_batch(_: NativeFailureBatch<Failure>) -> Self {
            Self
        }
    }

    #[test]
    fn only_a_capture_of_what_writes_the_log_can_hold_its_failures() {
        let server = |kind| {
            CollectionTarget::Shared(SharedResourceIdentity {
                engine: ENGINE,
                kind,
                namespace: NativeIdentity::new("cluster"),
                native: NativeIdentity::new("one"),
            })
        };
        let database = DatabaseIdentity::server(ENGINE, "orders", "db.example.test", 1000, None);
        assert!(Fact::recorded_on(&server(SharedResourceKind::Node), "log"));
        assert!(!Fact::recorded_on(&server(SharedResourceKind::Instance), "log"));
        assert!(!Fact::recorded_on(&database.into(), "log"));
    }
}

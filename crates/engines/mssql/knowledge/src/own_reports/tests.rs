//! What the tests of SQL Server's own reports share.
use culprit_model::disclosure::{QueryAccess, SqlDisclosure};
use culprit_protocol::NativeReadContext;

pub(super) fn granted_policy() -> SqlDisclosure {
    struct Granted;
    impl QueryAccess for Granted {
        fn allows_original_sql(&self, _: &culprit_model::EngineId) -> bool {
            true
        }
    }
    SqlDisclosure::at_publication(crate::test_support::engine(), &Granted)
}

pub(super) fn redacted_policy() -> SqlDisclosure {
    SqlDisclosure::redacted(crate::test_support::engine())
}

/// A read of one database of a server that nobody may learn the address of.
pub(super) fn context() -> NativeReadContext {
    let target = culprit_model::DatabaseIdentity::server(crate::ID, "orders", "private-host.invalid", 1433, None);
    NativeReadContext {
        target: target.into(),
        partition: culprit_protocol::SourcePartition::Target,
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:01Z".into(),
        database_writable: Some(true),
    }
}

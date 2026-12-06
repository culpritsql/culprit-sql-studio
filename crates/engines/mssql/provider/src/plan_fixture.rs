//! Controlled parser fixtures shared with provider integration tests.
use culprit_mssql_portable::ID;

pub fn test_read_context(database: &str) -> culprit_protocol::NativeReadContext {
    use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    use culprit_protocol::{NativeReadContext, SourcePartition};
    NativeReadContext {
        target: culprit_model::DatabaseIdentity {
            engine: ID,
            database: database.into(),
            location: culprit_model::DatabaseLocation::Server {
                host: "controlled-fixture.invalid".into(),
                port: 1433,
                instance: None,
            },
            incarnation: None,
        }
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("controlled-test"),
                native: NativeIdentity::new("instance"),
            }),
            epoch: Some("controlled-native-epoch".into()),
        },
        observed_from: "2026-11-14T12:00:00Z".into(),
        observed_until: "2026-11-14T12:00:01Z".into(),
        database_writable: None,
    }
}

pub mod deadlocks;

mod hints;

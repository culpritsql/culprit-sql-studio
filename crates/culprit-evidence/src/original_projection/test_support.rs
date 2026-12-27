//! A database observed on a known process, with a writable role and ordered read times.
use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{NativeReadContext, SourcePartition};

pub(super) fn context(from: u32, until: u32) -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(
            culprit_model::EngineId::from_static("test-owner"),
            "orders",
            "db.example",
            5432,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_model::EngineId::from_static("test-owner"),
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("instance"),
                native: NativeIdentity::new("primary"),
            }),
            epoch: Some("first-generation".into()),
        },
        observed_from: format!("2026-10-01T{from:02}:00:00Z"),
        observed_until: format!("2026-10-01T{until:02}:00:00Z"),
        database_writable: Some(true),
    }
}

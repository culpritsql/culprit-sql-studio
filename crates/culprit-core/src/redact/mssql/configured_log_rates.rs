//! Configuration values survive sharing; native namespace identifiers are consistently opaque.
use super::super::{redact_read_context, visit};
use crate::telemetry::*;
use culprit_model::{RedactionStamps, SensitiveKind};

fn read() -> Box<ConfiguredLogRateRead> {
    let secret = "credential-and-path-canary:/private/db/password";
    let mut database =
        crate::DatabaseIdentity::server(crate::engine_ids::MSSQL, "app", "private-host-canary", 1433, None);
    database.incarnation = Some(secret.into());
    Box::new(ConfiguredLogRateRead {
        context: NativeReadContext {
            target: database.into(),
            partition: SourcePartition::Target,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            database_writable: None,
        },
        source: StateSourceCoverage::observed(CONFIGURED_LOG_RATES_SOURCE.into(), 1, false),
        observation: Some(Box::new(ConfiguredLogRateLimits {
            observed_at: Some(canonical_time("2020-01-01T12:00:00Z").unwrap()),
            database_id: "7".into(),
            database_incarnation: secret.into(),
            workload_group_id: None,
            workload_group_bytes_per_second: Some("9007199254740993".into()),
            resource_pool_bytes_per_second: Some("0".into()),
            instance_bytes_per_second: None,
        })),
    })
}

fn stamp(read: &ConfiguredLogRateRead) -> RedactionStamps {
    visit::test_stamps::stamps_for(|record| {
        visit::visit_read_context(&read.context, record);
        if let Some(point) = &read.observation {
            record(SensitiveKind::Incarnation, &point.database_incarnation);
        }
    })
}

#[test]
fn sharing_keeps_exact_values_and_source_clocks_while_opaque_native_namespace_is_idempotent() {
    let original = read();
    assert!(original.is_valid_read(true));
    let stamps = stamp(&original);
    let lookup = stamps.lookup();
    let mut shared = original;
    shared
        .redact_for_sharing(|ctx| redact_read_context(ctx, &lookup), |inc| lookup.mask(SensitiveKind::Incarnation, inc))
        .unwrap();
    let text = serde_json::to_string(&shared).unwrap();
    for secret in ["private-host-canary", "credential-and-path-canary", "/private/db/password"] {
        assert!(!text.contains(secret));
    }
    assert!(text.contains("9007199254740993"));
    assert_eq!(shared.observation.as_ref().unwrap().resource_pool_bytes_per_second.as_deref(), Some("0"));
    assert_eq!(shared.context.observed_from, "2020-01-01T12:00:00Z");
    let already_shared = RedactionStamps::shared();
    let repeat = already_shared.lookup();
    shared
        .redact_for_sharing(|ctx| redact_read_context(ctx, &repeat), |inc| repeat.mask(SensitiveKind::Incarnation, inc))
        .unwrap();
    assert_eq!(serde_json::to_string(&shared).unwrap(), text);
}

#[test]
fn sharing_does_not_repair_a_foreign_original_namespace_or_invalid_rate() {
    let mut foreign = read();
    foreign.observation.as_mut().unwrap().database_incarnation = "another-original-database".into();
    let foreign_stamps = stamp(&foreign);
    let foreign_lookup = foreign_stamps.lookup();
    assert!(
        foreign
            .redact_for_sharing(
                |ctx| redact_read_context(ctx, &foreign_lookup),
                |inc| foreign_lookup.mask(SensitiveKind::Incarnation, inc),
            )
            .is_err()
    );
    let mut invalid = read();
    invalid.observation.as_mut().unwrap().instance_bytes_per_second = Some("-1".into());
    let invalid_stamps = stamp(&invalid);
    let invalid_lookup = invalid_stamps.lookup();
    assert!(
        invalid
            .redact_for_sharing(
                |ctx| redact_read_context(ctx, &invalid_lookup),
                |inc| invalid_lookup.mask(SensitiveKind::Incarnation, inc),
            )
            .is_err()
    );
}

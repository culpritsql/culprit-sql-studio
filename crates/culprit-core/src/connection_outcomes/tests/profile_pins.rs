use super::*;

#[test]
fn a_native_connection_counter_profile_uses_the_retained_targets_engine() {
    let mut read = snapshot();
    let original = read.observations[0].clone();
    for engine in Engine::ALL {
        read.target = DatabaseIdentity::server(engine, "fixture", "fixture.invalid", 5432, None).into();
        let profile = read.profile(&original);
        if engine == Engine::Postgres {
            let profile = profile.unwrap();
            assert_eq!(profile.scope, MeasurementScope::Database);
            assert_eq!(profile.observed_at.as_deref(), Some("2020-01-02T00:00:00Z"));
            assert!(
                profile.metrics.iter().any(|metric| metric.kind == ConnectionOutcomeMetricKind::SessionsEstablished)
            );
        } else {
            assert!(profile.is_none(), "{engine:?} cannot reuse PostgreSQL's native counter vocabulary");
        }
    }
}

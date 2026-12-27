use culprit_model::workload::RuntimeDistribution;
use culprit_model::workload::StatementRuntimeDistribution;
use culprit_model::workload::{RuntimeDuration, RuntimeHistogramBucket};
use culprit_model::{MeasurementScope, NativeIdentity, ResetMarker};

fn sample() -> StatementRuntimeDistribution {
    StatementRuntimeDistribution {
        identity: NativeIdentity::new("native-digest").qualified("schema", "db"),
        scope: MeasurementScope::Database,
        observed_at: culprit_model::UtcInstant::parse("2020-01-01T12:00:00.123456Z").unwrap(),
        reset: ResetMarker::Unknown,
        distribution: RuntimeDistribution::native_histogram(
            "native-histogram",
            vec![RuntimeHistogramBucket {
                lower: RuntimeDuration::Picoseconds { value: culprit_model::Counter::new(0) },
                upper: RuntimeDuration::Picoseconds { value: culprit_model::Counter::new(u64::MAX) },
                samples: culprit_model::Counter::new(9007199254740993),
            }],
        ),
    }
}

#[test]
fn operational_wrapper_requires_the_exact_declared_native_source_and_population_key() {
    let point = sample();
    let mut row = crate::Observation::sample(
        point.distribution.source.clone(),
        point.key().unwrap(),
        crate::ObservationBody::RuntimeDistribution(Box::new(point)),
    );
    assert!(row.is_valid());
    row.source = "another-native-source".into();
    assert!(!row.is_valid());
    row.source = "native-histogram".into();
    row.key = "different-key".into();
    assert!(!row.is_valid());
}

#[test]
fn the_distribution_envelope_must_follow_the_point_scope_even_with_a_fresh_key() {
    let mut point = sample();
    let row = |point: &StatementRuntimeDistribution| {
        crate::Observation::sample(
            point.distribution.source.clone(),
            point.key().unwrap(),
            crate::ObservationBody::RuntimeDistribution(Box::new(point.clone())),
        )
    };
    let mut observation = row(&point);
    point.scope = MeasurementScope::Server;
    let rebuilt = row(&point);
    observation.key.clone_from(&rebuilt.key);
    observation.body = rebuilt.body.clone();
    assert!(!observation.is_valid_sample());
    assert_eq!(rebuilt.scope, MeasurementScope::Server);
    assert!(rebuilt.is_valid_sample());
}

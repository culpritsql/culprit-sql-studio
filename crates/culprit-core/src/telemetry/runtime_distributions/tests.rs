use culprit_model::workload::RuntimeDistribution;
use culprit_model::workload::StatementRuntimeDistribution;
use culprit_model::workload::{RuntimeDistributionOrigin, RuntimeDuration, RuntimeHistogramBucket};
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
fn a_distribution_point_preserves_exact_native_units_counts_identity_and_unknown_reset() {
    let point = sample();
    assert!(point.is_valid());
    let json = serde_json::to_string(&point).unwrap();
    let restored: StatementRuntimeDistribution = serde_json::from_str(&json).unwrap();
    assert_eq!(restored, point);
    assert_eq!(restored.reset, ResetMarker::Unknown);
    assert_eq!(restored.distribution.histogram[0].samples.get(), 9_007_199_254_740_993);
    assert_eq!(restored.distribution.origin, RuntimeDistributionOrigin::NativeHistogram);
}

#[test]
fn independent_native_populations_clocks_scopes_and_qualifiers_have_distinct_keys() {
    let point = sample();
    let key = point.key().unwrap();
    for field in ["source", "clock", "scope", "identity"] {
        let mut other = point.clone();
        match field {
            "source" => other.distribution.source = "other-native-histogram".into(),
            "clock" => other.observed_at = culprit_model::UtcInstant::parse("2020-01-01T12:00:00.123457Z").unwrap(),
            "scope" => other.scope = MeasurementScope::Server,
            "identity" => {
                other.identity.qualifiers.insert("schema".into(), "another-db".into());
            }
            _ => unreachable!(),
        }
        assert_ne!(other.key().unwrap(), key, "{field}");
    }
    let mut equivalent_clock = point.clone();
    equivalent_clock.observed_at = culprit_model::UtcInstant::parse("2020-01-01T14:00:00.123456+02:00").unwrap();
    assert_eq!(equivalent_clock.key().unwrap(), key);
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
fn invalid_clocks_identities_and_populations_cannot_authorize_export() {
    let mut raw = serde_json::to_value(sample()).unwrap();
    raw["observed_at"] = serde_json::json!("native-local-clock");
    assert!(serde_json::from_value::<StatementRuntimeDistribution>(raw).is_err(), "clock");
    for field in ["identity", "reset", "population", "bounds"] {
        let mut point = sample();
        match field {
            "identity" => point.identity.id.clear(),
            "reset" => point.reset = ResetMarker::At("unknown".into()),
            "population" => {
                point.distribution.population = culprit_model::workload::DistributionPopulation::NativeCounters {
                    sample_count: Some(culprit_model::Counter::new(1)),
                }
            }
            "bounds" => {
                point.distribution.histogram[0].upper =
                    RuntimeDuration::Picoseconds { value: culprit_model::Counter::new(0) }
            }
            _ => unreachable!(),
        }
        assert!(!point.is_valid(), "{field}");
        assert!(point.key().is_err(), "{field}");
    }
}

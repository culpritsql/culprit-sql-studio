//! Two performance counters of which the server gives a ratio.
use culprit_model::MeasurementScope;
use culprit_model::identity::NativeIdentity;
use culprit_model::native_counters::{
    CounterNature, CounterRatioKind, CounterRatioSupport, CounterUnit, NativeCounterRatio, NativeCounterSample,
    NativeCounterSet,
};
use culprit_model::runtime_measurement::MeasurementValue;
use culprit_model::time::ResetMarker;

pub fn sample() -> NativeCounterSet {
    let counters = [
        ("hits", 9_007_199_254_740_993u64, CounterNature::FractionNumerator, "537003264"),
        ("base", 9_007_199_254_740_994, CounterNature::FractionBase, "1073939712"),
    ]
    .into_iter()
    .map(|(key, value, nature, code)| NativeCounterSample {
        key: key.into(),
        value: MeasurementValue::count(value),
        unit: CounterUnit::Count,
        nature,
        scope: MeasurementScope::Server,
        reset: ResetMarker::Unknown,
        native_object: "private-cache-owner".into(),
        native_name: key.into(),
        native_instance: None,
        native_type: Some(code.into()),
    })
    .collect();
    NativeCounterSet {
        identity: NativeIdentity::new("native-counter-read"),
        scope: MeasurementScope::Server,
        counters,
        ratios: vec![NativeCounterRatio {
            kind: CounterRatioKind::LocalSsdCacheHit,
            numerator: Some("hits".into()),
            base: Some("base".into()),
            support: CounterRatioSupport::Supported,
            observed_at: Some("2020-01-01T12:00:00.5Z".into()),
        }],
        ratio_gaps: vec![],
        properties: Default::default(),
    }
}

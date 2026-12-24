use crate::{StatementCounter, StatementCounterSample};
use culprit_model::identity::NativeQueryIdentity;
use culprit_model::runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit};

#[test]
fn cumulative_statement_counters_preserve_exact_values_and_reset_uncertainty() {
    let sample = StatementCounterSample {
        member: None,
        scope: culprit_model::MeasurementScope::Database,
        distributions: vec![],
        identity: NativeQueryIdentity {
            query_id: "fingerprint".into(),
            qualifiers: [("userid".into(), "17".into())].into(),
        },
        observed_at: culprit_model::UtcInstant::parse("2020-01-01T00:00:00Z").unwrap(),
        reset: culprit_model::time::ResetMarker::Unknown,
        totals: vec![
            StatementCounter {
                key: RuntimeMetricKey::Executions,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(9_007_199_254_740_993),
            },
            StatementCounter {
                key: RuntimeMetricKey::Duration,
                unit: RuntimeMetricUnit::Milliseconds,
                total: MeasurementValue::Real(1.25),
            },
        ],
    };
    assert!(sample.is_valid());
    let encoded = serde_json::to_value(&sample).unwrap();
    assert_eq!(encoded["totals"][0]["total"]["value"], "9007199254740993");
    assert_eq!(serde_json::from_value::<StatementCounterSample>(encoded).unwrap(), sample);
    let mut reset = sample.clone();
    reset.reset = culprit_model::time::ResetMarker::Generation("new-epoch".into());
    assert!(reset.is_valid());
    assert_eq!(sample.key().unwrap(), reset.key().unwrap(), "reset evidence changes the sample, not its native query");
    reset.totals[0].total = MeasurementValue::Real(1.5);
    assert!(!reset.is_valid(), "execution counts must stay exact integers");
}

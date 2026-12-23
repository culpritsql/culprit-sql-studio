use super::*;

#[test]
fn a_reported_metric_keeps_its_name_only_when_it_can_be_one() {
    let reported = |metric: &str| {
        let wire = serde_json::json!({ "scope": "server", "metric": metric, "value": 78.0, "limit": 70.0 });
        serde_json::from_value::<PressureReading>(wire).unwrap()
    };
    assert_eq!(reported("avg_instance_cpu_percent").metric.as_deref(), Some("avg_instance_cpu_percent"));
    for text in ["", "a name", "\u{1b}[31mred", "Größe", &"x".repeat(65)] {
        assert_eq!(reported(text), PressureReading { metric: None, ..reported("cpu") }, "{text:?}");
    }
}

#[test]
fn a_missing_number_stays_missing_and_says_that_the_load_is_unknown() {
    let missing = PressureReading {
        scope: MeasurementScope::Pool,
        metric: Some("avg_cpu_percent".into()),
        value: None,
        limit: Some(80.0),
        sample_age_seconds: Some(12),
    };
    let wire = serde_json::to_value(&missing).unwrap();
    assert!(wire.get("value").is_none(), "{wire}");
    assert_eq!(CollectionStop::from_error(&missing.refusal()), CollectionStop::PressureUnavailable);
}

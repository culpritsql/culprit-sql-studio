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
        resource: None,
        metric: Some("avg_cpu_percent".into()),
        value: None,
        limit: Some(80.0),
        sample_age_seconds: Some(12),
    };
    let wire = serde_json::to_value(&missing).unwrap();
    assert!(wire.get("value").is_none(), "{wire}");
    assert_eq!(CollectionStop::from_error(&missing.refusal()), CollectionStop::PressureUnavailable);
}

#[test]
fn a_refusal_names_its_load_only_if_both_the_number_and_the_resource_are_known() {
    let full = PressureReading {
        scope: MeasurementScope::Pool,
        resource: Some(LimitedResource::Workers),
        metric: Some("max_worker_percent".into()),
        value: Some(50.0),
        limit: Some(50.0),
        sample_age_seconds: Some(12),
    };
    let load = MeasuredLoad { scope: MeasurementScope::Pool, resource: LimitedResource::Workers };
    assert_eq!(full.load(), Some(load));
    let (no_value, no_resource) =
        (PressureReading { value: None, ..full.clone() }, PressureReading { resource: None, ..full.clone() });
    assert_eq!((no_value.load(), no_resource.load()), (None, None));
    let stop = |reading: PressureReading| CollectionStop::from_error(&reading.refusal());
    assert_eq!(stop(full), CollectionStop::Pressure);
    assert_eq!([no_value, no_resource].map(stop), [CollectionStop::PressureUnavailable; 2]);
}

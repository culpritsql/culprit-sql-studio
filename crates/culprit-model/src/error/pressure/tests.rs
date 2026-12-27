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
fn a_reading_says_what_was_measured_or_what_is_missing() {
    let measured = |resource, metric: &str, value, limit| PressureReading {
        scope: MeasurementScope::Server,
        resource: Some(resource),
        metric: Some(metric.into()),
        value: Some(value),
        limit: Some(limit),
        sample_age_seconds: Some(12),
    };
    let cpu = measured(LimitedResource::Cpu, "avg_instance_cpu_percent", 92.4, 80.0);
    let waits = measured(LimitedResource::MemoryGrants, "grant_waiters", 6.0, 1.0);
    let without_value = PressureReading { resource: None, value: None, ..cpu.clone() };
    let of_pool = |age| PressureReading::without_sample(MeasurementScope::Pool, age);
    for (reading, sentence) in [
        (
            cpu,
            "The CPU load on the server was too high for this read: avg_instance_cpu_percent was 92.4, and Culprit's \
             limit is 80. The sample was 12.0 s old.",
        ),
        (
            waits,
            "The number of waits for query memory on the server was too high for this read: grant_waiters was 6, and \
             Culprit's limit is 1. The sample was 12.0 s old.",
        ),
        (without_value, "The load was unknown: the server gave no value for avg_instance_cpu_percent."),
        (of_pool(Some(300)), "The load was unknown: the last sample of the elastic pool was 5 min old."),
        (of_pool(None), "The load was unknown: the elastic pool gave no usable sample."),
    ] {
        assert_eq!(reading.message().render(), sentence, "{reading:?}");
    }
}

/// The names of the counters are the server's own. So the sentence says in plain words what each of them measures.
#[test]
fn a_reading_says_in_plain_words_what_there_was_too_little_of_and_whose_load_it_was() {
    use LimitedResource::{Cpu, DataReads, LogWrites, MemoryGrants, ServerMemory, Workers};
    use MeasurementScope::{Database, Pool, Server};
    let said = |scope, resource, metric: &str, value, limit| {
        let metric = Some(metric.into());
        let reading = PressureReading {
            scope,
            resource: Some(resource),
            metric,
            value: Some(value),
            limit,
            sample_age_seconds: Some(0),
        };
        reading.message().render()
    };
    for (scope, resource, metric, (value, limit), (value_said, limit_said), sentence) in [
        (Database, Cpu, "avg_cpu_percent", (75.5, 70.0), ("75.5", "70"), "The CPU load on the database"),
        (Pool, Workers, "max_worker_percent", (61.0, 50.0), ("61", "50"), "The use of workers on the elastic pool"),
        (Database, DataReads, "avg_data_io_percent", (95.0, 80.0), ("95", "80"), "The I/O load on the database"),
        (
            Server,
            DataReads,
            "longest_io_related_wait_ms",
            (1_512.0, 1_000.0),
            ("1,512", "1,000"),
            "The I/O load on the server",
        ),
        (
            Pool,
            LogWrites,
            "avg_log_write_percent",
            (99.0, 80.0),
            ("99", "80"),
            "The load of log writes on the elastic pool",
        ),
        (
            Server,
            MemoryGrants,
            "grant_waiters",
            (3.0, 1.0),
            ("3", "1"),
            "The number of waits for query memory on the server",
        ),
        (Server, ServerMemory, "memory_percent", (97.0, 90.0), ("97", "90"), "The memory use on the server"),
    ] {
        let expected = format!(
            "{sentence} was too high for this read: {metric} was {value_said}, and Culprit's limit is {limit_said}."
        );
        assert_eq!(said(scope, resource, metric, value, Some(limit)), expected);
    }
    // A flag of the server has no limit of ours, and it doesn't count anybody who waits.
    for (resource, metric) in [(ServerMemory, "system_memory_low"), (MemoryGrants, "process_physical_low")] {
        let expected = format!("The server itself reported that it was short of memory: {metric}.");
        assert_eq!(said(Server, resource, metric, 1.0, None), expected);
    }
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

#[test]
fn two_samples_say_the_same_only_about_the_same_load_and_limit() {
    let first = PressureReading {
        scope: MeasurementScope::Server,
        resource: Some(LimitedResource::Cpu),
        metric: Some("avg_instance_cpu_percent".into()),
        value: Some(92.0),
        limit: Some(80.0),
        sample_age_seconds: Some(12),
    };
    let later = PressureReading { value: Some(92.1), sample_age_seconds: Some(3), ..first.clone() };
    assert!(later.repeats(&first) && first.repeats(&later));
    let of = |change: fn(&mut PressureReading)| {
        let mut other = first.clone();
        change(&mut other);
        other
    };
    for other in [
        of(|other| other.scope = MeasurementScope::Pool),
        of(|other| other.resource = Some(LimitedResource::Workers)),
        of(|other| other.metric = Some("max_worker_percent".into())),
        of(|other| other.limit = Some(70.0)),
        of(|other| other.value = None),
        of(|other| other.sample_age_seconds = None),
    ] {
        assert!(!other.repeats(&first) && !first.repeats(&other), "{other:?}");
    }
    let unknown = |age| PressureReading::without_sample(MeasurementScope::Server, age);
    assert!(unknown(Some(300)).repeats(&unknown(Some(360))));
}

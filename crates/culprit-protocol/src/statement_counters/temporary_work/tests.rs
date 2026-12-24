use super::{
    Counter, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter, StatementCounterSample, StatementTemporaryWork,
};
use culprit_model::{NativeQueryIdentity, runtime_measurement::MeasurementValue};

fn metric(key: RuntimeMetricKey, unit: RuntimeMetricUnit, value: u64) -> StatementCounter {
    StatementCounter { key, unit, total: MeasurementValue::count(value) }
}

fn sample(totals: Vec<StatementCounter>) -> StatementCounterSample {
    StatementCounterSample {
        member: None,
        identity: NativeQueryIdentity { query_id: "native-query".into(), qualifiers: Default::default() },
        scope: culprit_model::MeasurementScope::Database,
        observed_at: culprit_model::UtcInstant::parse("2020-01-01T12:00:00.123456789Z").unwrap(),
        reset: culprit_model::time::ResetMarker::Unknown,
        totals,
        distributions: vec![],
    }
}

#[test]
fn mixed_native_families_preserve_exact_counts_without_using_an_engine_or_native_metric_name() {
    let original = sample(vec![
        metric(RuntimeMetricKey::TemporaryTables, RuntimeMetricUnit::Count, u64::MAX),
        metric(RuntimeMetricKey::TemporaryDiskTables, RuntimeMetricUnit::Count, 0),
        metric(RuntimeMetricKey::SortMergePasses, RuntimeMetricUnit::Count, 9_007_199_254_740_993),
        metric(RuntimeMetricKey::TemporaryBlocksRead, RuntimeMetricUnit::Pages { bytes_per_page: 8192 }, 0),
        metric(
            RuntimeMetricKey::TemporaryBlocksWritten,
            RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
            9_007_199_254_740_993,
        ),
    ]);
    let work = original.temporary_work("embedding-native-source").unwrap();
    assert_eq!(
        work,
        vec![
            StatementTemporaryWork::BlockIo {
                source: "embedding-native-source".into(),
                bytes_per_block: Some(8192),
                read_blocks: Some(Counter::new(0)),
                written_blocks: Some(Counter::new(9_007_199_254_740_993)),
                read_time_ms: None,
                write_time_ms: None
            },
            StatementTemporaryWork::TableCreation {
                source: "embedding-native-source".into(),
                created_tables: Some(Counter::new(u64::MAX)),
                disk_tables: Some(Counter::new(0)),
                sort_merge_passes: Some(Counter::new(9_007_199_254_740_993))
            },
        ]
    );
    assert_eq!(original.reset, culprit_model::time::ResetMarker::Unknown);
    assert_eq!(original.observed_at.as_str(), "2020-01-01T12:00:00.123456789Z");
}

#[test]
fn zero_is_retained_while_missing_metrics_and_opaque_native_lookalikes_remain_unknown() {
    let zero = sample(vec![metric(RuntimeMetricKey::TemporaryDiskTables, RuntimeMetricUnit::Count, 0)]);
    let work = zero.temporary_work("native").unwrap();
    assert_eq!(
        work,
        vec![StatementTemporaryWork::TableCreation {
            source: "native".into(),
            created_tables: None,
            disk_tables: Some(Counter::new(0)),
            sort_merge_passes: None
        }]
    );
    assert!(!work[0].has_observed_work());
    let opaque = sample(vec![metric(
        RuntimeMetricKey::Native("mysql.temporary-disk-tables".into()),
        RuntimeMetricUnit::Count,
        99,
    )]);
    assert!(opaque.temporary_work("native").unwrap().is_empty());
}

#[test]
fn time_only_native_observations_keep_unknown_block_counts_and_convert_declared_units_once() {
    for (unit, native) in [
        (RuntimeMetricUnit::Picoseconds, 1_500_000_000.0),
        (RuntimeMetricUnit::Nanoseconds, 1_500_000.0),
        (RuntimeMetricUnit::Microseconds, 1500.0),
        (RuntimeMetricUnit::Milliseconds, 1.5),
        (RuntimeMetricUnit::Seconds, 0.0015),
    ] {
        let row = sample(vec![StatementCounter {
            key: RuntimeMetricKey::TemporaryReadTime,
            unit,
            total: MeasurementValue::Real(native),
        }]);
        assert_eq!(
            row.temporary_work("native").unwrap(),
            vec![StatementTemporaryWork::BlockIo {
                source: "native".into(),
                bytes_per_block: None,
                read_blocks: None,
                written_blocks: None,
                read_time_ms: Some(1.5),
                write_time_ms: None,
            }]
        );
    }
}

#[test]
fn incompatible_page_sizes_units_duplicate_metrics_and_fractional_counts_are_rejected() {
    let cases = [
        vec![
            metric(RuntimeMetricKey::TemporaryBlocksRead, RuntimeMetricUnit::Pages { bytes_per_page: 8192 }, 1),
            metric(RuntimeMetricKey::TemporaryBlocksWritten, RuntimeMetricUnit::Pages { bytes_per_page: 4096 }, 1),
        ],
        vec![metric(RuntimeMetricKey::TemporaryBlocksRead, RuntimeMetricUnit::Count, 1)],
        vec![metric(RuntimeMetricKey::TemporaryDiskTables, RuntimeMetricUnit::Bytes, 1)],
        vec![
            metric(RuntimeMetricKey::TemporaryTables, RuntimeMetricUnit::Count, 1),
            metric(RuntimeMetricKey::TemporaryTables, RuntimeMetricUnit::Count, 2),
        ],
        vec![StatementCounter {
            key: RuntimeMetricKey::TemporaryTables,
            unit: RuntimeMetricUnit::Count,
            total: MeasurementValue::Real(1.0),
        }],
        vec![metric(RuntimeMetricKey::TemporaryBlocksWritten, RuntimeMetricUnit::Pages { bytes_per_page: 1234 }, 1)],
    ];
    for totals in cases {
        assert!(sample(totals).temporary_work("native").is_err());
    }
}

#[test]
fn an_invalid_native_counter_cannot_be_removed_to_save_a_partial_result() {
    let valid = metric(RuntimeMetricKey::TemporaryTables, RuntimeMetricUnit::Count, 1);
    for (original, bad) in [
        (metric(RuntimeMetricKey::TemporaryDiskTables, RuntimeMetricUnit::Count, 1), "01"),
        (metric(RuntimeMetricKey::TemporaryBlocksRead, RuntimeMetricUnit::Pages { bytes_per_page: 8192 }, 1), "+1"),
    ] {
        let point = sample(vec![valid.clone(), original]);
        assert!(point.temporary_work("native").is_ok());
        let mut wire = serde_json::to_value(&point).unwrap();
        wire["totals"][1]["total"]["value"] = serde_json::json!(bad);
        assert!(serde_json::from_value::<StatementCounterSample>(wire).is_err());
    }
    let invalid = metric(RuntimeMetricKey::TemporaryBlocksRead, RuntimeMetricUnit::Pages { bytes_per_page: 1234 }, 1);
    assert!(sample(vec![valid, invalid]).temporary_work("native").is_err());
}

#[test]
fn integer_duration_does_not_silently_lose_the_last_native_tick() {
    let point =
        |ticks| sample(vec![metric(RuntimeMetricKey::TemporaryReadTime, RuntimeMetricUnit::Milliseconds, ticks)]);
    assert!(point(1 << 53).temporary_work("native").is_ok());
    assert!(point((1 << 53) + 1).temporary_work("native").is_err());
}

#[test]
fn malformed_identity_clock_reset_values_and_unbounded_time_conversion_do_not_yield_work() {
    let good = sample(vec![metric(RuntimeMetricKey::TemporaryTables, RuntimeMetricUnit::Count, 1)]);
    for source in ["", " ", "native\nsource"] {
        assert!(good.temporary_work(source).is_err());
    }
    let mut bad = good.clone();
    bad.identity.query_id.clear();
    assert!(bad.temporary_work("native").is_err());
    let mut bad = good.clone();
    bad.reset = culprit_model::time::ResetMarker::At("not-a-time".into());
    assert!(bad.temporary_work("native").is_err());
    for clock in ["not-a-time", "2020-01-01T12:00:00.1234567891Z"] {
        let mut wire = serde_json::to_value(&good).unwrap();
        wire["observed_at"] = serde_json::json!(clock);
        assert!(serde_json::from_value::<StatementCounterSample>(wire).is_err());
    }
    for value in [-1.0, f64::NAN, f64::INFINITY, f64::MAX] {
        let bad = sample(vec![StatementCounter {
            key: RuntimeMetricKey::TemporaryWriteTime,
            unit: RuntimeMetricUnit::Seconds,
            total: MeasurementValue::Real(value),
        }]);
        assert!(bad.temporary_work("native").is_err());
    }
}

#[test]
fn an_admitted_statement_keeps_outcomes_and_work_on_the_original_scope_and_source() {
    let source = crate::ObservedSourceId::new("one-source");
    let sample = sample(vec![
        metric(RuntimeMetricKey::Errors, RuntimeMetricUnit::Count, u64::MAX),
        metric(RuntimeMetricKey::Warnings, RuntimeMetricUnit::Count, 0),
        metric(RuntimeMetricKey::TemporaryTables, RuntimeMetricUnit::Count, 17),
        metric(RuntimeMetricKey::TemporaryBlocksRead, RuntimeMetricUnit::Pages { bytes_per_page: 8192 }, 23),
    ]);
    let key = sample.key().unwrap();
    let envelope = |key| crate::ObservedSample::plain(&source, key, sample.scope);
    assert!(crate::StatementPoint::bind(envelope("another-statement"), &sample).is_none());
    let mut other_scope = envelope(&key);
    other_scope.scope = culprit_model::MeasurementScope::Node;
    assert!(crate::StatementPoint::bind(other_scope, &sample).is_none());
    let mut conflicting = envelope(&key);
    let unrelated = culprit_model::NativeIdentity::new("other-statement");
    conflicting.identity = Some(&unrelated);
    assert!(crate::StatementPoint::bind(conflicting, &sample).is_none());
    let point = crate::StatementPoint::bind(envelope(&key), &sample).unwrap();
    let (work, outcomes) = point.measurements(None::<()>).unwrap();
    assert_eq!(point.source(), &source);
    assert_eq!(outcomes.errors, Some(Counter::new(u64::MAX)));
    assert_eq!(outcomes.warnings, Some(Counter::new(0)));
    assert_eq!(work, sample.temporary_work(&source).unwrap());
    assert_eq!(work.len(), 2);
    assert!(work.iter().all(StatementTemporaryWork::is_valid));
}

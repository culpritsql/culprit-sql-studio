use culprit_model::Counter;
use culprit_model::resources::{FileIoCounters, FileSize, FileSizeLimit};

fn counters() -> FileIoCounters {
    FileIoCounters {
        native_database_id: "7".into(),
        database: Some("app".into()),
        file_id: "1".into(),
        native_name: Some("app_data".into()),
        native_type: Some("0".into()),
        kind: culprit_model::FileKind::Data,
        context: culprit_model::resources::FileIoContext::STORAGE,
        scope: culprit_model::resources::FileScope::Database,
        reset: culprit_model::time::ResetMarker::Unknown,
        reads: Counter::new(10),
        read_ms: Some(Counter::new(25)),
        queued_read_ms: Some(Counter::new(9007199254740993)),
        read_bytes: Some(Counter::new(81920)),
        writes: Counter::new(0),
        write_ms: Some(Counter::new(0)),
        queued_write_ms: Some(Counter::new(0)),
        write_bytes: Some(Counter::new(0)),
        logical_size: Some(FileSize::Bytes { bytes: Counter::new(9007199254740993) }),
        maximum_size: Some(FileSizeLimit::Unlimited),
        size_on_disk_bytes: Some(Counter::new(4096)),
        sample_uptime_ms: Some(Counter::new(1000)),
    }
}

#[test]
fn native_governance_counters_and_independent_sizes_round_trip_without_float_conversion() {
    let original = counters();
    assert!(original.is_valid());
    let serialized = serde_json::to_string(&original).unwrap();
    assert!(serialized.contains("9007199254740993"));
    assert_eq!(serde_json::from_str::<FileIoCounters>(&serialized).unwrap(), original);
    assert_eq!(original.size_on_disk_bytes, Some(Counter::new(4096)));
    assert_ne!(original.logical_size, Some(FileSize::Bytes { bytes: Counter::new(4096) }));
}

#[test]
fn unknown_zero_not_applicable_and_limit_sentinels_are_distinct_native_facts() {
    let mut raw = counters();
    raw.logical_size = None;
    raw.maximum_size = None;
    raw.queued_read_ms = None;
    assert!(raw.is_valid());
    assert_eq!(raw.queued_write_ms, Some(Counter::new(0)));
    for size in [FileSize::Bytes { bytes: Counter::new(0) }, FileSize::NotApplicable] {
        raw.logical_size = Some(size.clone());
        assert!(raw.is_valid());
        assert_eq!(serde_json::from_value::<FileSize>(serde_json::to_value(&size).unwrap()).unwrap(), size);
    }
    for limit in [FileSizeLimit::NoGrowth, FileSizeLimit::Unlimited, FileSizeLimit::Bytes { bytes: Counter::new(8192) }]
    {
        raw.maximum_size = Some(limit);
        assert!(raw.is_valid());
    }
    assert_ne!(
        serde_json::to_value(FileSizeLimit::NoGrowth).unwrap(),
        serde_json::to_value(FileSizeLimit::Unlimited).unwrap()
    );
}

#[test]
fn malformed_or_out_of_range_integers_cannot_be_admitted_as_governance_or_file_gauges() {
    for invalid in ["", "01", "-1", "1.5", "NaN", "18446744073709551616"] {
        for field in ["queued_read_ms", "queued_write_ms", "reads", "writes"] {
            let mut raw = serde_json::to_value(counters()).unwrap();
            raw[field] = serde_json::json!(invalid);
            assert!(serde_json::from_value::<FileIoCounters>(raw).is_err(), "{field}: {invalid}");
        }
        for field in ["logical_size", "maximum_size"] {
            let mut raw = serde_json::to_value(counters()).unwrap();
            raw[field] = serde_json::json!({"kind": "bytes", "bytes": invalid});
            assert!(serde_json::from_value::<FileIoCounters>(raw).is_err(), "{field}: {invalid}");
        }
    }
    assert!(!FileSizeLimit::Bytes { bytes: Counter::new(0) }.is_valid());
}

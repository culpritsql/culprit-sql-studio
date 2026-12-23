//! What a sample of the processor has to look like before it is trusted.
use crate::resources::processor::{
    MSSQL_CPU_HISTORY_KIND, MSSQL_CPU_HISTORY_OBJECT, MssqlCpuHistoryPoint, MssqlCpuPoolPoint, MssqlProcessCpuPoint,
};
use crate::test_support::cpu_pools::{context, pool, sample};
use crate::test_support::process_cpu::original;
use culprit_model::native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet};
use culprit_model::plan::digest;
use culprit_model::runtime_measurement::MeasurementValue;
use culprit_model::time::ResetMarker;
use culprit_protocol::SourcePartition;

fn history(platform: &str, process: &str, idle: &str) -> NativeCounterSet {
    let mut sample = sample(MSSQL_CPU_HISTORY_KIND, MSSQL_CPU_HISTORY_OBJECT, "7");
    sample.properties.extend([
        ("host_platform".into(), platform.into()),
        ("record_ms_ticks".into(), "400".into()),
        ("process_utilization".into(), process.into()),
        ("system_idle".into(), idle.into()),
    ]);
    sample
}

#[test]
fn native_pool_counter_keeps_exact_ms_unknown_reset_and_all_logical_capacity_distinct() {
    let sample = pool();
    let point = MssqlCpuPoolPoint::from_original(&sample, &context()).unwrap();
    assert_eq!(point.total_ms(), Some(9_007_199_254_740_993));
    assert_eq!(point.host_processors(), "64");
    assert_eq!(point.statistics_started(), "2020-01-01T05:00:00.0030000");
    let mut zero = sample.clone();
    zero.counters[0].value = MeasurementValue::count(0);
    assert_eq!(MssqlCpuPoolPoint::from_sample(&zero).unwrap().total_ms(), Some(0));
    zero.counters.clear();
    assert_eq!(MssqlCpuPoolPoint::from_sample(&zero).unwrap().total_ms(), None);
    let restored: NativeCounterSet = serde_json::from_slice(&serde_json::to_vec(&sample).unwrap()).unwrap();
    assert_eq!(restored, sample);
}

#[test]
fn wrong_native_unit_counter_reset_capacity_and_extra_property_refuse_without_normalization() {
    for case in 0..6 {
        let mut bad = pool();
        match case {
            0 => bad.counters[0].unit = CounterUnit::Count,
            1 => bad.counters[0].reset = ResetMarker::Generation(digest(b"invented-reset")),
            2 => {
                bad.properties.insert("host_logical_processors".into(), "0".into());
            }
            3 => {
                bad.properties.insert("statistics_started_without_offset".into(), "2020-01-01T05:00:00Z".into());
            }
            4 => {
                bad.properties.insert("other_process_cpu".into(), "50".into());
            }
            _ => {
                let mut wire = serde_json::to_value(&bad).unwrap();
                wire["counters"][0]["value"]["value"] = serde_json::json!("-1");
                assert!(serde_json::from_value::<culprit_model::native_counters::NativeCounterSet>(wire).is_err());
                bad.counters[0].value = MeasurementValue::count(i64::MAX as u64 + 1);
            }
        };
        assert!(MssqlCpuPoolPoint::from_sample(&bad).is_err(), "{case}");
    }
}

#[test]
fn native_history_does_not_turn_linux_idle_or_unknown_platform_raw_fields_into_measurements() {
    for (platform, process, idle, expected_process, expected_idle) in [
        ("Windows", "10", "50", Some("10"), Some("50")),
        ("Linux", "10", "0", Some("10"), None),
        ("Unknown", "10", "0", None, None),
        ("Windows", "180", "-1", None, None),
    ] {
        let sample = history(platform, process, idle);
        let point = MssqlCpuHistoryPoint::from_original(&sample, &context()).unwrap();
        assert_eq!(point.raw_process(), Some(process));
        assert_eq!(point.raw_idle(), Some(idle));
        assert_eq!(point.process_percent(), expected_process);
        assert_eq!(point.idle_percent(), expected_idle);
        assert_eq!(point.record_ticks(), "400");
        assert!(sample.counters.is_empty());
    }
    let mut old = history("Linux", "10", "0");
    old.properties.insert("major".into(), "14".into());
    assert_eq!(MssqlCpuHistoryPoint::from_sample(&old).unwrap().process_percent(), None);
}

#[test]
fn stale_or_future_native_record_and_changed_original_process_cannot_borrow_current_owner() {
    for ticks in ["99", "501"] {
        let mut sample = history("Windows", "10", "50");
        sample.properties.insert("record_ms_ticks".into(), ticks.into());
        assert!(MssqlCpuHistoryPoint::from_sample(&sample).is_err());
    }
    let sample = pool();
    let mut changed = context();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.partition else { panic!() };
    *epoch = Some(digest(b"restarted"));
    assert!(MssqlCpuPoolPoint::from_original(&sample, &changed).is_err());
    let mut outside = context();
    outside.observed_until = "2020-01-01T05:59:59Z".into();
    assert!(MssqlCpuPoolPoint::from_original(&sample, &outside).is_err());
}

#[test]
fn windows_other_process_cpu_uses_one_original_record_and_keeps_native_inputs_unchanged() {
    for (process, idle, expected) in
        [("10", "50", 40), ("10", "90", 0), ("0", "0", 100), ("0", "100", 0), ("100", "0", 0)]
    {
        let sample = history("Windows", process, idle);
        let original = serde_json::to_value(&sample).unwrap();
        let point = MssqlCpuHistoryPoint::from_original(&sample, &context()).unwrap();
        assert_eq!(point.other_process_percent(), Some(expected));
        assert_eq!(point.raw_process(), Some(process));
        assert_eq!(point.raw_idle(), Some(idle));
        assert_eq!(point.record_ticks(), "400");
        assert_eq!(serde_json::to_value(&sample).unwrap(), original);
        assert!(!sample.properties.contains_key("other_process_cpu_percent"));
    }
}

#[test]
fn other_process_cpu_refuses_missing_unsupported_and_incompatible_inputs_without_clamping() {
    for (platform, process, idle) in [
        ("Linux", "10", "0"),
        ("Unknown", "10", "50"),
        ("Windows", "60", "50"),
        ("Windows", "101", "0"),
        ("Windows", "0", "101"),
        ("Windows", "-1", "50"),
        ("Windows", "10", "-1"),
    ] {
        let sample = history(platform, process, idle);
        let point = MssqlCpuHistoryPoint::from_original(&sample, &context()).unwrap();
        assert_eq!(point.other_process_percent(), None, "{platform}/{process}/{idle}");
        assert_eq!(point.raw_process(), Some(process));
        assert_eq!(point.raw_idle(), Some(idle));
    }
    for missing in ["process_utilization", "system_idle", "host_platform"] {
        let mut sample = history("Windows", "10", "50");
        sample.properties.remove(missing);
        assert_eq!(MssqlCpuHistoryPoint::from_original(&sample, &context()).unwrap().other_process_percent(), None);
    }
    let mut old = history("Windows", "10", "50");
    old.properties.insert("major".into(), "13".into());
    assert_eq!(MssqlCpuHistoryPoint::from_sample(&old).unwrap().other_process_percent(), None);
    assert!(
        MssqlCpuHistoryPoint::from_original(&pool(), &context()).is_err(),
        "pool totals are a different native population"
    );
    let mut changed_owner = context();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut changed_owner.partition else { panic!() };
    *epoch = Some(digest(b"another-native-process"));
    assert!(MssqlCpuHistoryPoint::from_original(&history("Windows", "10", "50"), &changed_owner).is_err());
}

#[test]
fn exact_process_totals_zero_and_unknown_roundtrip_without_a_cpu_percentage() {
    let (context, sample) = original();
    let sample: NativeCounterSet = serde_json::from_slice(&serde_json::to_vec(&sample).unwrap()).unwrap();
    let point = MssqlProcessCpuPoint::from_original(&sample, &context).unwrap();
    assert_eq!((point.user_ms(), point.kernel_ms()), (Some(9_007_199_254_740_993), Some(0)));
    let mut unknown = sample.clone();
    unknown.counters.clear();
    let point = MssqlProcessCpuPoint::from_original(&unknown, &context).unwrap();
    assert_eq!((point.user_ms(), point.kernel_ms()), (None, None));
    assert!(sample.counters.iter().all(|value| value.unit == CounterUnit::Milliseconds));
}

#[test]
fn changed_member_process_epoch_database_scope_and_outside_clock_cannot_borrow_original_authority() {
    let (context, sample) = original();
    let mut wrong_member = context.clone();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut wrong_member.partition else { panic!() };
    member.native.id = "other-instance".into();
    let mut restarted = context.clone();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut restarted.partition else { panic!() };
    *epoch = Some(digest(b"restarted"));
    let mut old_clock = context.clone();
    old_clock.observed_until = "2020-01-01T11:59:59Z".into();
    for (name, invalid) in [("member", wrong_member), ("restart", restarted), ("clock", old_clock)] {
        assert!(MssqlProcessCpuPoint::from_original(&sample, &invalid).is_err(), "{name}");
    }
    let mut unknown = context.clone();
    unknown.partition = SourcePartition::Target;
    assert!(MssqlProcessCpuPoint::from_original(&sample, &unknown).is_err());
}

#[test]
fn a_process_counter_is_a_total_of_this_process_since_it_started() {
    let refused = |change: fn(&mut NativeCounterSample)| {
        let (_, mut sample) = original();
        change(&mut sample.counters[0]);
        MssqlProcessCpuPoint::from_sample(&sample).is_err()
    };
    assert!(!refused(|_| ()));
    assert!(refused(|counter| counter.native_name = "another counter".into()));
    assert!(refused(|counter| counter.native_object = "sys.dm_os_performance_counters".into()));
    assert!(refused(|counter| counter.unit = CounterUnit::Count));
    assert!(refused(|counter| counter.nature = CounterNature::Gauge));
    assert!(refused(|counter| counter.reset = ResetMarker::Generation(digest(b"another process"))));
    assert!(refused(|counter| counter.native_instance = Some("shop".into())));
    assert!(refused(|counter| counter.native_type = Some("272696576".into())));
}

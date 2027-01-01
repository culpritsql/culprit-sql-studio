use super::{MssqlCompilationStage, MssqlCompilationTimings};
use crate::query_store::{
    compilation::{MssqlQueryCompilation, compilation_owner},
    identity::query_store_database_namespace,
};
use culprit_model::{
    Counter, DatabaseIdentity, DatabaseLocation, NativeQueryIdentity, ResetMarker,
    plan::{DefinitionPayload, PayloadUnavailable},
    resources::CompilationMemory,
    workload::StatementOrigin,
};
use culprit_protocol::{CollectionTarget, NativeReadContext, QueryIdGeneration, SourcePartition};

fn observation() -> MssqlQueryCompilation {
    MssqlQueryCompilation {
        query_ids: QueryIdGeneration::InTarget,
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        origin: StatementOrigin::Unknown,
        identity: NativeQueryIdentity {
            query_id: "3".into(),
            qualifiers: [
                ("context_settings_id".into(), "5".into()),
                ("object_id".into(), "0".into()),
                ("query_hash".into(), "0123456789ABCDEF".into()),
                ("initial_compile_at".into(), "2020-01-01T06:00:00.1533333Z".into()),
            ]
            .into(),
        },
        last_compile_at: "2020-01-01T06:01:00Z".into(),
        compilations: Counter::new(9_007_199_254_740_993),
        average_duration_us: 1500.5,
        timings: MssqlCompilationTimings::default(),
        memory: Some(CompilationMemory { average_kb: Some(4096.5), last_kb: Some(8192.0), maximum_kb: Some(16384.0) }),
        seconds_since_first_compile: -1,
        reset: ResetMarker::Unknown,
    }
}

#[test]
fn native_last_values_are_exact_and_averages_remain_independent_approximate_measurements() {
    let timings = MssqlCompilationTimings {
        last_duration_us: Some(Counter::new(9_007_199_254_740_993)),
        binding: MssqlCompilationStage {
            average_duration_us: Some(125.5),
            last_duration_us: Some(Counter::new(0)),
            average_cpu_us: None,
            last_cpu_us: Some(Counter::new(i64::MAX as u64)),
        },
        optimization: MssqlCompilationStage {
            average_duration_us: None,
            last_duration_us: None,
            average_cpu_us: Some(0.0),
            last_cpu_us: None,
        },
    };
    assert!(timings.is_valid());
    let encoded = serde_json::to_value(&timings).unwrap();
    assert_eq!(encoded["last_duration_us"], "9007199254740993");
    assert_eq!(encoded["binding"]["last_cpu_us"], i64::MAX.to_string());
    assert_eq!(encoded["binding"]["last_duration_us"], "0");
    assert!(encoded["binding"]["average_cpu_us"].is_null());
    assert_eq!(encoded["optimization"]["average_cpu_us"], 0.0);
    assert_eq!(serde_json::from_value::<MssqlCompilationTimings>(encoded.clone()).unwrap(), timings);
    for invented in ["total_cpu_us", "total_duration_us", "concurrent_compilations", "active_memory_kb"] {
        assert!(!encoded.to_string().contains(invented));
    }
}

#[test]
fn counts_beyond_bigint_or_nonfinite_negative_averages_do_not_become_valid_zero_measurements() {
    for value in [i64::MAX as u64 + 1, u64::MAX].map(|value| Some(Counter::new(value))) {
        let mut timings = MssqlCompilationTimings { last_duration_us: value, ..Default::default() };
        assert!(!timings.is_valid(), "{value:?}");
        timings.last_duration_us = None;
        timings.binding.last_cpu_us = value;
        assert!(!timings.is_valid(), "{value:?}");
    }
    for value in [-1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut timings = MssqlCompilationTimings::default();
        timings.binding.average_duration_us = Some(value);
        assert!(!timings.is_valid());
        timings.binding.average_duration_us = None;
        timings.optimization.average_cpu_us = Some(value);
        assert!(!timings.is_valid());
    }
    assert!(
        MssqlCompilationTimings::default().is_valid(),
        "all unknown is a valid incomplete measurement, never a zero"
    );
}

#[test]
fn timing_values_never_change_the_query_incarnation_or_repair_a_foreign_namespace() {
    let mut row = observation();
    let key = row.key().unwrap();
    row.timings.last_duration_us = Some(Counter::new(9_007_199_254_740_993));
    row.timings.binding.average_cpu_us = Some(1.25);
    assert_eq!(row.key().unwrap(), key);
    let body = serde_json::to_vec(&row).unwrap();
    let mut other = row.clone();
    other.timings.binding.average_cpu_us = Some(2.5);
    assert_eq!(other.key().unwrap(), key);
    assert_ne!(
        serde_json::to_vec(&other).unwrap(),
        body,
        "immutable body authentication includes timings independently of identity"
    );
    other.identity.qualifiers.insert("context_settings_id".into(), "6".into());
    assert_ne!(other.key().unwrap(), key);
    other = row.clone();
    other.identity.qualifiers.insert("initial_compile_at".into(), "2020-01-01T06:00:01Z".into());
    assert_ne!(other.key().unwrap(), key);
    row.timings.optimization.last_duration_us = Some(Counter::new(u64::MAX));
    assert!(!row.is_valid() && row.key().is_err());
}

#[test]
fn logical_database_namespace_is_shared_without_inventing_acquisition_bounds() {
    let target = CollectionTarget::from(DatabaseIdentity {
        engine: crate::ID,
        location: DatabaseLocation::Server { host: "alias.invalid".into(), port: 1433, instance: None },
        database: "app".into(),
        incarnation: Some("native-logical-db".into()),
    });
    let expected = query_store_database_namespace(&target, &SourcePartition::Target).unwrap();
    let context = NativeReadContext {
        target: target.clone(),
        partition: SourcePartition::Target,
        observed_from: "2020-01-01T06:00:00Z".into(),
        observed_until: "2020-01-01T06:00:01Z".into(),
        database_writable: None,
    };
    let in_target = QueryIdGeneration::InTarget;
    assert_eq!(compilation_owner(&context, &in_target).map(|owner| owner.database), Some(expected));
    let mut invalid = context.clone();
    invalid.observed_until = "2020-01-01T05:00:00Z".into();
    assert!(compilation_owner(&invalid, &in_target).is_none());
    let mut unknown = target.clone();
    let CollectionTarget::Database(database) = &mut unknown else { panic!("database") };
    database.incarnation = None;
    assert!(query_store_database_namespace(&unknown, &SourcePartition::Target).is_none());
    assert!(
        query_store_database_namespace(&target, &SourcePartition::InstanceLocal { member: None, epoch: None })
            .is_none()
    );
}

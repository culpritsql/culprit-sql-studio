use std::collections::BTreeMap;

use super::{
    Companion, CompanionSelection, CounterPoint, CounterRow, Definition, Definitions, StatementWindows,
    difference_sample, exact_calls, postgres_sample_metrics, project_population,
};
use crate::statements::{guarded_sample_owner, is_top_level};
use culprit_model::{
    DatabaseIdentity, MeasurementScope, NativeIdentity, NativeQueryIdentity, ResetMarker, SharedResourceIdentity,
    SharedResourceKind, WaitClass,
    derived_diagnosis::CollectedAnalysisLimit,
    plan::DefinitionPayload,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    workload::StatementOrigin,
};
use culprit_protocol::{NativeReadContext, SourcePartition, StatementCounterSample};

fn sample(calls: &str, observed_at: &str) -> StatementCounterSample {
    let mut qualifiers = BTreeMap::new();
    qualifiers.insert("stats_since".into(), "2026-10-01T00:00:00.000000000Z".into());
    qualifiers.insert("postmaster_started_at".into(), "2026-10-01T00:00:00.000000000Z".into());
    qualifiers.insert("dbid".into(), "16384".into());
    qualifiers.insert("userid".into(), "10".into());
    qualifiers.insert("toplevel".into(), "true".into());
    StatementCounterSample {
        member: None,
        scope: MeasurementScope::Database,
        identity: NativeQueryIdentity { query_id: "42".into(), qualifiers },
        observed_at: observed_at.into(),
        reset: ResetMarker::At("2026-10-01T00:00:00.000000000Z".into()),
        totals: vec![
            StatementCounter {
                key: RuntimeMetricKey::Executions,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::Integer(calls.into()),
            },
            StatementCounter {
                key: RuntimeMetricKey::Native("postgres.shared-block-hits".into()),
                unit: RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                total: MeasurementValue::Integer("70".into()),
            },
            StatementCounter {
                key: RuntimeMetricKey::Native("postgres.shared-block-reads".into()),
                unit: RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                total: MeasurementValue::Integer("30".into()),
            },
            StatementCounter {
                key: RuntimeMetricKey::Native("postgres.shared-io-read-time".into()),
                unit: RuntimeMetricUnit::Milliseconds,
                total: MeasurementValue::Real(12.5),
            },
        ],
        distributions: vec![],
    }
}

#[test]
fn guards_differences_and_projects_postgres_statement_counters() {
    let before = sample("10", "2026-10-01T01:00:00.000000000Z");
    let after = sample("25", "2026-10-01T02:00:00.000000000Z");
    assert!(guarded_sample_owner(&before).is_ok());
    assert!(is_top_level(&before.identity));
    assert_eq!(exact_calls(&before), Some(10));

    let delta = difference_sample(&before, &after).unwrap();
    assert_eq!(exact_calls(&delta), Some(15));
    assert!(difference_sample(&after, &before).is_none());

    let metrics = postgres_sample_metrics(&before);
    assert_eq!(metrics.physical_reads, Some(30.0));
    assert_eq!(metrics.logical_reads, Some(100.0));
    assert_eq!(metrics.io_wait_ms, Some(12.5));
    assert!(metrics.io_wait_type.is_some());
}

fn context(from: u32, until: u32) -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(crate::ID, "orders", "db.example", 5432, None).into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("instance"),
                native: NativeIdentity::new("primary"),
            }),
            epoch: Some("first-generation".into()),
        },
        observed_from: format!("2026-10-01T{from:02}:00:00Z"),
        observed_until: format!("2026-10-01T{until:02}:00:00Z"),
        database_writable: Some(true),
    }
}

#[test]
fn companions_use_the_nearest_unambiguous_clock_and_the_same_read_owner() {
    let primary = context(10, 11);
    let mut definitions = CompanionSelection::new(&primary, Companion::Definitions).unwrap();
    let mut counters = CompanionSelection::new(&primary, Companion::PrecedingCounters).unwrap();
    let mut role = context(9, 10);
    role.database_writable = Some(false);
    let mut other = context(9, 10);
    let SourcePartition::InstanceLocal { epoch, .. } = &mut other.partition else { unreachable!() };
    *epoch = Some("later-generation".into());
    for (position, read) in
        [context(11, 12), context(7, 8), context(8, 9), context(8, 9), role, other, context(10, 11)].iter().enumerate()
    {
        definitions.offer(position, read).unwrap();
        counters.offer(position, read).unwrap();
    }
    assert_eq!(definitions.selected(), Some(6));
    assert_eq!(counters.selected(), None);
    let mut fallback = CompanionSelection::new(&primary, Companion::Definitions).unwrap();
    fallback.offer(8, &context(12, 13)).unwrap();
    fallback.offer(9, &context(11, 12)).unwrap();
    assert_eq!(fallback.selected(), Some(9));
}

fn measured(id: &str, calls: u64, clock: &str) -> StatementCounterSample {
    let mut sample = sample(&calls.to_string(), clock);
    sample.identity.query_id = id.into();
    sample.totals.push(StatementCounter {
        key: RuntimeMetricKey::Duration,
        unit: RuntimeMetricUnit::Milliseconds,
        total: MeasurementValue::Real(calls as f64 * 10.0),
    });
    sample
}

#[test]
fn retained_counters_require_the_same_extrema_evidence_as_native_reads() {
    use crate::{
        fixtures::statement_rows::{metadata, row},
        statements::{counters, validate_guarded_sample},
    };
    let meta = metadata(180_006);
    let sample = counters(&row(), &meta).unwrap();
    validate_guarded_sample(&sample, &meta).unwrap();
    assert!(guarded_sample_owner(&sample).is_ok());
    for reset in [ResetMarker::Unknown, ResetMarker::At("2020-01-03T00:00:00Z".into())] {
        let mut edited = sample.clone();
        edited.distributions[0].extrema_reset = reset;
        assert!(edited.is_valid());
        assert!(validate_guarded_sample(&edited, &meta).is_err());
        assert!(guarded_sample_owner(&edited).is_err());
    }
}

#[test]
fn saved_counters_may_predate_startup_but_the_observation_cannot() {
    let point = context(3, 4);
    let mut entry = measured("42", 7, &point.observed_until);
    let started = "postmaster_started_at".to_owned();
    entry.identity.qualifiers.insert(started.clone(), "2026-10-01T04:00:00.000000000Z".into());
    assert!(guarded_sample_owner(&entry).is_ok());
    entry.identity.qualifiers.insert(started, "2026-10-01T04:00:00.000000001Z".into());
    assert!(guarded_sample_owner(&entry).is_err());
}

#[test]
fn a_statement_population_cannot_mix_databases_or_server_generations() {
    let owner = context(3, 4);
    let first = measured("42", 7, &owner.observed_until);
    let mut second = measured("43", 3, &owner.observed_until);
    second.identity.qualifiers.insert("userid".into(), "11".into());
    let admitted = |other: &StatementCounterSample| {
        let rows = [
            CounterRow { position: 0, record_id: None, sample: &first },
            CounterRow { position: 1, record_id: None, sample: other },
        ];
        CounterPoint::guarded(&owner, &rows).is_some()
    };
    assert!(admitted(&second), "different users share the same database");
    for (field, value) in [("dbid", "16385"), ("postmaster_started_at", "2026-10-01T00:00:01.000000000Z")] {
        let mut foreign = second.clone();
        foreign.identity.qualifiers.insert(field.into(), value.into());
        assert!(guarded_sample_owner(&foreign).is_ok());
        assert!(!admitted(&foreign), "{field}");
    }
}

#[test]
fn zero_calls_cannot_connect_statement_windows_across_native_owners() {
    let earlier = context(1, 2);
    let later = context(3, 4);
    let old = measured("42", 0, &earlier.observed_until);
    let baseline = [CounterRow { position: 0, record_id: None, sample: &old }];
    let previous = CounterPoint::guarded(&earlier, &baseline).unwrap();
    let mut current = measured("43", 3, &later.observed_until);
    let since = "2026-10-01T02:30:00.000000000Z";
    current.identity.qualifiers.insert("stats_since".into(), since.into());
    current.reset = ResetMarker::At(since.into());
    let comparable = |sample: &StatementCounterSample| {
        let rows = [CounterRow { position: 0, record_id: None, sample }];
        let point = CounterPoint::guarded(&later, &rows).unwrap();
        previous
            .interval_until(point, &Definitions::default(), |_| panic!("new entry has no prior receipt"))
            .unwrap()
            .is_some()
    };
    assert!(comparable(&current));
    for (field, value) in [("dbid", "16385"), ("postmaster_started_at", "2026-10-01T02:00:01.000000000Z")] {
        let mut foreign = current.clone();
        foreign.identity.qualifiers.insert(field.into(), value.into());
        assert!(!comparable(&foreign), "{field}");
    }
}

#[test]
fn unknown_work_stays_in_the_denominator_and_only_application_rows_get_evidence() {
    let context = context(1, 2);
    let app = measured("42", 10, &context.observed_until);
    let mut unknown = measured("42", 25, &context.observed_until);
    unknown.identity.qualifiers.insert("userid".into(), "22".into());
    let internal = measured("51", 50, &context.observed_until);
    let rows = [&app, &unknown, &internal]
        .into_iter()
        .enumerate()
        .map(|(position, sample)| CounterRow { position, record_id: Some(position.to_string()), sample })
        .collect::<Vec<_>>();
    let point = CounterPoint::guarded(&context, &rows).unwrap();
    let sql =
        DefinitionPayload::sql_with_grammar("SELECT * FROM invoices", culprit_postgres_portable::PROFILE.grammar());
    let mut definitions = Definitions::default();
    let application =
        Definition { position: 3, identity: &app.identity, origin: StatementOrigin::Application, sql: &sql };
    definitions.record(application).unwrap();
    assert!(definitions.record(application).is_err());
    definitions
        .record(Definition {
            position: 2,
            identity: &internal.identity,
            origin: StatementOrigin::EngineInternal,
            sql: &sql,
        })
        .unwrap();
    let projection =
        project_population(point, &definitions, StatementWindows::default(), |identity| Ok(identity.query_id.clone()))
            .unwrap();
    assert!(projection.partial);
    assert!(projection.limitations.iter().any(|limit| limit.reason == CollectedAnalysisLimit::MissingQueryDefinition
        && limit.record_id.as_deref() == Some("1")));
    let workload = projection.workload.unwrap();
    assert_eq!(workload.total_executions, 35.0);
    assert_eq!(workload.total_time_ms, 350.0);
    assert_eq!(workload.query_count, 2.0);
    assert_eq!(workload.queries.len(), 1);
    assert_eq!(workload.queries[0].waits[0].category, Some(WaitClass::Io));
    assert_eq!(projection.evidence.len(), 1);
    assert_eq!(projection.evidence[0].definition.position, 3);
    assert_eq!(projection.evidence[0].counter, 0);
}

#[test]
fn an_evicted_entry_with_unknown_origin_withholds_the_interval_until_proven_internal() {
    let earlier = context(0, 1);
    let later = context(2, 3);
    let evicted = measured("42", 10, &earlier.observed_until);
    let previous = [CounterRow { position: 0, record_id: None, sample: &evicted }];
    let earlier_point = CounterPoint::guarded(&earlier, &previous).unwrap();
    let current_point = CounterPoint::guarded(&later, &[]).unwrap();
    let mut definitions = Definitions::default();
    fn no_reference(_: usize) -> culprit_model::Result<culprit_protocol::DiagnosticEvidenceRef> {
        panic!("there is no surviving native row")
    }
    assert!(earlier_point.interval_until(current_point, &definitions, no_reference).unwrap().is_none());
    let sql =
        DefinitionPayload::sql_with_grammar("/* culprit */ SELECT 1", culprit_postgres_portable::PROFILE.grammar());
    definitions
        .record(Definition { position: 0, identity: &evicted.identity, origin: StatementOrigin::Culprit, sql: &sql })
        .unwrap();
    let interval = earlier_point.interval_until(current_point, &definitions, no_reference).unwrap().unwrap();
    let windows = StatementWindows::from_current(interval, || panic!("over one hour")).unwrap();
    let different = context(3, 4);
    let point = CounterPoint::guarded(&different, &[]).unwrap();
    assert!(project_population(point, &definitions, windows, |_| panic!("no projection")).is_err());
}

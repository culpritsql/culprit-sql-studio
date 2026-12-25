use std::collections::BTreeMap;

use super::window::{Definition, Definitions, StatementWindows};
use super::{CounterPoint, difference_sample, exact_calls, postgres_sample_metrics, projection::project_population};
use crate::paged_capture::STATEMENTS;
use crate::statements::{guarded_sample_owner, is_top_level};
use culprit_model::{
    DatabaseIdentity, MeasurementScope, NativeIdentity, NativeQueryIdentity, ResetMarker, SharedResourceIdentity,
    SharedResourceKind, WaitClass,
    derived_diagnosis::CollectedAnalysisLimit,
    plan::DefinitionPayload,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    workload::StatementOrigin,
};
use culprit_protocol::{NativeReadContext, SourcePartition, StatementCounterRow, StatementCounterSample};

fn sample(calls: u64, observed_at: &str) -> StatementCounterSample {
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
        observed_at: culprit_model::UtcInstant::parse(observed_at).unwrap(),
        reset: ResetMarker::At("2026-10-01T00:00:00.000000000Z".into()),
        totals: vec![
            StatementCounter {
                key: RuntimeMetricKey::Executions,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(calls),
            },
            StatementCounter {
                key: RuntimeMetricKey::Native("postgres.shared-block-hits".into()),
                unit: RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                total: MeasurementValue::count(70),
            },
            StatementCounter {
                key: RuntimeMetricKey::Native("postgres.shared-block-reads".into()),
                unit: RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                total: MeasurementValue::count(30),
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
    let before = sample(10, "2026-10-01T01:00:00.000000000Z");
    let after = sample(25, "2026-10-01T02:00:00.000000000Z");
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

fn measured(id: &str, calls: u64, clock: &str) -> StatementCounterSample {
    let mut sample = sample(calls, clock);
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
fn a_statement_population_must_come_from_its_declared_view_even_without_rows() {
    let owner = context(3, 4);
    let sample = measured("42", 7, &owner.observed_until);
    let observed = [StatementCounterRow { position: 0, record_id: None, sample: &sample }];
    for rows in [observed.as_slice(), &[]] {
        assert!(CounterPoint::guarded(STATEMENTS, &owner, rows).is_some());
        assert!(CounterPoint::guarded("pg_stat_activity", &owner, rows).is_none());
    }
}

#[test]
fn a_statement_population_cannot_mix_databases_or_server_generations() {
    let owner = context(3, 4);
    let first = measured("42", 7, &owner.observed_until);
    let mut second = measured("43", 3, &owner.observed_until);
    second.identity.qualifiers.insert("userid".into(), "11".into());
    let admitted = |other: &StatementCounterSample| {
        let rows = [
            StatementCounterRow { position: 0, record_id: None, sample: &first },
            StatementCounterRow { position: 1, record_id: None, sample: other },
        ];
        CounterPoint::guarded(STATEMENTS, &owner, &rows).is_some()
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
    let baseline = [StatementCounterRow { position: 0, record_id: None, sample: &old }];
    let previous = CounterPoint::guarded(STATEMENTS, &earlier, &baseline).unwrap();
    let mut current = measured("43", 3, &later.observed_until);
    let since = "2026-10-01T02:30:00.000000000Z";
    current.identity.qualifiers.insert("stats_since".into(), since.into());
    current.reset = ResetMarker::At(since.into());
    let comparable = |sample: &StatementCounterSample| {
        let rows = [StatementCounterRow { position: 0, record_id: None, sample }];
        let point = CounterPoint::guarded(STATEMENTS, &later, &rows).unwrap();
        let interval = previous.interval_until(point, &Definitions::default()).unwrap();
        if let Some(window) = &interval {
            assert!(window.samples.values().all(|(_, position)| position.is_none()), "new entry has no prior receipt");
        }
        interval.is_some()
    };
    assert!(comparable(&current));
    for (field, value) in [("dbid", "16385"), ("postmaster_started_at", "2026-10-01T02:00:01.000000000Z")] {
        let mut foreign = current.clone();
        foreign.identity.qualifiers.insert(field.into(), value.into());
        assert!(!comparable(&foreign), "{field}");
    }
}

/// Before version 1.11 of the extension an entry can be evicted and come back without a trace. Its difference would then
/// look exact and be too small.
#[test]
fn entries_without_a_recorded_start_give_no_interval() {
    let contexts = [context(1, 2), context(3, 4)];
    let interval = |starts: [bool; 2]| {
        let samples = [0, 1].map(|at| {
            let mut sample = measured("42", 10 + at as u64, &contexts[at].observed_until);
            if !starts[at] {
                sample.identity.qualifiers.remove("stats_since");
                sample.reset = ResetMarker::Unknown;
            }
            sample
        });
        let rows = samples.each_ref().map(|sample| [StatementCounterRow { position: 0, record_id: None, sample }]);
        let [earlier, later] =
            [0, 1].map(|at| CounterPoint::guarded(STATEMENTS, &contexts[at], &rows[at]).expect("a point of its own"));
        earlier.interval_until(later, &Definitions::default()).unwrap().is_some()
    };
    assert!(interval([true, true]));
    for starts in [[false, false], [false, true], [true, false]] {
        assert!(!interval(starts), "{starts:?}");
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
        .zip(["0", "1", "2"])
        .enumerate()
        .map(|(position, (sample, id))| StatementCounterRow { position, record_id: Some(id), sample })
        .collect::<Vec<_>>();
    let point = CounterPoint::guarded(STATEMENTS, &context, &rows).unwrap();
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
    assert_eq!(projection.evidence[0].definition, 3);
    assert_eq!(projection.evidence[0].counter, 0);
}

#[test]
fn an_evicted_entry_with_unknown_origin_withholds_the_interval_until_proven_internal() {
    let earlier = context(0, 1);
    let later = context(2, 3);
    let evicted = measured("42", 10, &earlier.observed_until);
    let previous = [StatementCounterRow { position: 0, record_id: None, sample: &evicted }];
    let earlier_point = CounterPoint::guarded(STATEMENTS, &earlier, &previous).unwrap();
    let current_point = CounterPoint::guarded(STATEMENTS, &later, &[]).unwrap();
    let mut definitions = Definitions::default();
    assert!(earlier_point.interval_until(current_point, &definitions).unwrap().is_none());
    let sql =
        DefinitionPayload::sql_with_grammar("/* culprit */ SELECT 1", culprit_postgres_portable::PROFILE.grammar());
    definitions
        .record(Definition { position: 0, identity: &evicted.identity, origin: StatementOrigin::Culprit, sql: &sql })
        .unwrap();
    let interval = earlier_point.interval_until(current_point, &definitions).unwrap().unwrap();
    assert!(interval.samples.is_empty(), "evicted entries cannot supply any earlier measurement");
    let windows = StatementWindows::from_current(interval, || panic!("over one hour")).unwrap();
    let different = context(3, 4);
    let point = CounterPoint::guarded(STATEMENTS, &different, &[]).unwrap();
    assert!(project_population(point, &definitions, windows, |_| panic!("no projection")).is_err());
}

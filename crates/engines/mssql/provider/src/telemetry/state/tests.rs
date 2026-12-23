mod native_catalog;
use super::*;
use crate::{
    operations::native,
    resources::test_support::{FakeRead, latest_row, replace},
    value::{Rec, Val},
};
use culprit_model::Counter;
use culprit_mssql_knowledge::{
    catalog::reads::settings::capture::SettingsRequest,
    operations::{queues::QueueKind, storage::OperationalRows},
    query_store::snapshot::{QueryPlanPoint, QueryPlanRows},
    resources::counter_capture::{CounterRead, CounterRows},
    session::scripted::refusal,
};

fn identity() -> Rec {
    Rec::of(&[
        ("database_name", Val::Text("sample".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}
fn database_context() -> subject::Identity {
    let mut database = DatabaseIdentity::server(culprit_mssql_knowledge::ID, "sample", "fixture.invalid", 1433, None);
    database.incarnation = Some("logical-guid".into());
    subject::Identity::Database { database, physical: "physical-guid".into() }
}
pub(in crate::telemetry) fn clock(metadata: bool, at: &str) -> Rec {
    Rec::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(i64::from(metadata)))])
}
pub(super) fn property_clock(metadata: bool, at: &str) -> Rec {
    replace(&crate::database_properties::tests::row(at), &[("metadata_visibility", Val::Int(i64::from(metadata)))])
}
pub(in crate::telemetry) fn pressure(high: bool) -> Rec {
    replace(
        &latest_row("2020-01-01T06:01:30Z"),
        &[
            ("avg_instance_cpu_percent", Val::Float(if high { 90.0 } else { 10.0 })),
            ("max_worker_percent", Val::Float(10.0)),
            ("avg_data_io_percent", Val::Float(10.0)),
            ("avg_log_write_percent", Val::Float(10.0)),
        ],
    )
}
pub(super) use crate::operations::native::test_support::{file_row, space_row, temp_space_row};

fn sequence() -> Rec {
    Rec::of(&[
        ("native_id", Val::Text("identity:123:1".into())),
        ("name", Val::Text("dbo.items.id".into())),
        ("table_name", Val::Text("dbo.items".into())),
        ("current_value", Val::Text("9007199254740993".into())),
        ("step", Val::Text("1".into())),
        ("min_value", Val::Text("1".into())),
        ("max_value", Val::Text("9223372036854775807".into())),
        ("cycles", Val::Int(0)),
    ])
}
fn budget() -> CollectionBudget {
    CollectionBudget { page_rows: 2, ..Default::default() }
}
fn source(metadata: bool, fail_files: bool, final_identity: Rec) -> NativeOperational {
    source_initial(metadata, fail_files, identity(), final_identity)
}
fn source_initial(metadata: bool, fail_files: bool, initial_identity: Rec, final_identity: Rec) -> NativeOperational {
    source_with_properties(
        metadata,
        fail_files,
        initial_identity,
        final_identity,
        property_clock(metadata, "2020-01-01T06:02:00Z"),
    )
}
fn source_with_properties(
    metadata: bool,
    fail_files: bool,
    initial_identity: Rec,
    final_identity: Rec,
    properties: Rec,
) -> NativeOperational {
    let has_configured_log_rates = initial_identity.columns().any(|(name, _)| name == "configured_log_database_id");
    let mut replies = vec![
        Ok(vec![Rec::of(&[
            ("edition", Val::Int(5)),
            ("configured_log_rate_capability", Val::Int(i64::from(has_configured_log_rates))),
        ])]),
        Ok(vec![initial_identity]),
        Ok(vec![properties]),
    ];
    for kind in native::Kind::SCAN {
        if matches!(kind, native::Kind::SuspectPages | native::Kind::Temp)
            || (kind == native::Kind::Sequences && !metadata)
        {
            continue;
        }
        replies.push(Ok(vec![pressure(false)]));
        replies.push(if fail_files && kind == native::Kind::Filegroups {
            Err(refusal(ErrorCode::PermissionDenied, 300))
        } else {
            Ok(match kind {
                native::Kind::Sequences => vec![sequence()],
                native::Kind::Filegroups => vec![space_row(), file_row()],
                _ => vec![space_row()],
            })
        });
    }
    replies.extend([Ok(vec![pressure(false)]), Ok(vec![crate::storage_io::tests::row()])]);
    for _ in culprit_mssql_knowledge::operations::reads::queues::KINDS {
        replies.extend([
            Ok(vec![pressure(false)]),
            Ok(vec![culprit_mssql_knowledge::operations::reads::queues::fixture::row()]),
        ]);
    }
    replies.extend([
        Ok(vec![pressure(false)]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::version_store::fixture::row()]),
    ]);
    replies.extend([Ok(vec![pressure(false)]), Ok(vec![])]);
    replies.extend([
        Ok(vec![pressure(false)]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::version_store::persistent::fixture::layout(5, 12, 1, 1)]),
        Ok(vec![Rec::of(&[("adr", Val::Int(0))])]),
    ]);
    replies.extend([Ok(vec![clock(metadata, "2020-01-01T06:02:01Z")]), Ok(vec![final_identity])]);
    NativeOperational::with_io(
        FakeRead::new(replies),
        &CollectionSubject::Database,
        &budget(),
        "fixture.invalid".into(),
        1433,
    )
    .unwrap()
}
fn record_count(frame: &OperationalFrame) -> usize {
    frame.batches.iter().map(|batch| batch.population.record_count()).sum()
}

#[tokio::test]
async fn missing_index_capture_preserves_partial_associations_and_catalog_visibility() {
    for (metadata, final_metadata, links) in
        [(true, true, true), (true, true, false), (true, false, true), (false, false, true)]
    {
        let mut replies = vec![
            Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
            Ok(vec![identity()]),
            Ok(vec![clock(metadata, "2020-01-01T06:02:00Z")]),
        ];
        if metadata {
            replies.extend([
                Ok(vec![pressure(false)]),
                Ok(vec![culprit_mssql_knowledge::catalog::reads::missing_indexes::fixture::row()]),
            ]);
            replies.push(if links { Ok(Vec::new()) } else { Err(refusal(ErrorCode::PermissionDenied, 300)) });
        }
        replies.extend([Ok(vec![clock(final_metadata, "2020-01-01T06:02:01Z")]), Ok(vec![identity()])]);
        let budget = crate::telemetry::streamed::catalog_budget(&CollectionBudget::default());
        let mut source = crate::telemetry::missing_indexes::from_reader(
            FakeRead::new(replies),
            &budget,
            "fixture.invalid".into(),
            1433,
        );
        let frame = source.observe().await.unwrap();
        assert_eq!(frame.coverage.source, crate::sources::MISSING_INDEXES.name);
        if metadata {
            assert_eq!(frame.coverage.records, 1);
            assert_eq!(frame.coverage.complete_scope, final_metadata && links);
            assert_eq!(
                frame.coverage.state,
                if final_metadata && links { SourceState::Collected } else { SourceState::Partial }
            );
            assert_eq!(frame.indexes.len(), 1);
            assert_eq!(frame.indexes[0].query_hashes.is_some(), links);
            assert!(frame.indexes[0].key().is_ok());
        } else {
            assert_eq!(frame.coverage.state, SourceState::Unavailable);
            assert_eq!(frame.coverage.records, 0);
            assert!(frame.indexes.is_empty());
        }
        assert!(source.verify().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn bounded_operational_pages_retain_units_exact_sequence_values_and_unknown_parts() {
    let mut source = source(true, false, identity());
    let frame = source.observe().await.unwrap();
    assert_eq!(record_count(&frame), 11);
    assert_eq!(
        frame.sources.iter().find(|source| source.source == crate::sources::SUSPECT_PAGES.name).unwrap().state,
        SourceState::NotApplicable
    );
    for shared in [
        crate::sources::TEMP_CAPACITY.name,
        crate::sources::PERFORMANCE_COUNTERS.name,
        crate::sources::PROCESSOR_TOPOLOGY.name,
        crate::sources::COMPILATION_GATEWAYS.name,
    ] {
        assert!(!frame.sources.iter().any(|source| source.source == shared));
    }
    let sequence = frame
        .batches
        .iter()
        .find_map(|batch| match &batch.population {
            OperationalPopulation::Storage(rows) => match rows.as_ref() {
                OperationalRows::Sequences(rows) => Some(&rows[0].capacity),
                _ => None,
            },
            _ => None,
        })
        .expect("exact sequence evidence");
    assert_eq!(sequence.current, "9007199254740993");
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn missing_permissions_and_restricted_metadata_are_never_reported_as_empty_sources() {
    let mut source = source(false, true, identity());
    let frame = source.observe().await.unwrap();
    for name in [crate::sources::FILE_CAPACITY.name, crate::sources::SEQUENCE_CAPACITY.name] {
        let coverage = frame.sources.iter().find(|item| item.source == name).unwrap();
        assert_eq!(coverage.state, SourceState::Unavailable);
        assert_eq!(coverage.records, 0);
        assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
        assert!(!coverage.complete_scope);
    }
    assert_eq!(frame.sources[0].state, SourceState::Collected);
    assert_eq!(
        frame.sources.iter().find(|source| source.source == crate::sources::LOG_CAPACITY.name).unwrap().state,
        SourceState::Collected
    );
}

#[tokio::test]
async fn source_pressure_stops_before_further_statistics_clocks_or_verification_queries() {
    for (sample, reason) in [
        (pressure(true), CollectionStop::Pressure),
        (replace(&pressure(false), &[("avg_cpu_percent", Val::Float(95.0))]), CollectionStop::Pressure),
        (replace(&pressure(false), &[("avg_cpu_percent", Val::Null)]), CollectionStop::PressureUnavailable),
    ] {
        let replies = vec![
            Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
            Ok(vec![identity()]),
            Ok(vec![property_clock(true, "2020-01-01T06:02:00Z")]),
            Ok(vec![sample]),
        ];
        let mut source = NativeOperational::with_io(
            FakeRead::new(replies),
            &CollectionSubject::Database,
            &budget(),
            "fixture.invalid".into(),
            1433,
        )
        .unwrap();
        assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), reason);

        assert!(source.verify().await.is_err());
        assert_eq!(source.query_count(), 4);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_read_only_replica_is_rejected_before_operational_reads_and_at_final_verification() {
    let readonly = replace(&identity(), &[("updateability", Val::Text("READ_ONLY".into()))]);
    let replies = vec![Ok(vec![Rec::of(&[("edition", Val::Int(5))])]), Ok(vec![readonly.clone()])];
    let mut initial = NativeOperational::with_io(
        FakeRead::new(replies),
        &CollectionSubject::Database,
        &budget(),
        "fixture.invalid".into(),
        1433,
    )
    .unwrap();
    assert_eq!(initial.observe().await.err().unwrap().code, ErrorCode::Unsupported);
    assert_eq!(initial.query_count(), 2);
    let mut changed = source(true, false, readonly);
    changed.observe().await.unwrap();
    assert_eq!(changed.verify().await.unwrap_err().code, ErrorCode::Unsupported);
}

fn point_reader(reply: crate::read::ReadResult<Vec<Rec>>) -> FakeRead {
    FakeRead::new(point_replies(reply))
}
pub(in crate::telemetry) fn point_replies(
    reply: crate::read::ReadResult<Vec<Rec>>,
) -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![clock(false, "2020-01-01T06:02:00Z")]),
        Ok(vec![pressure(false)]),
        reply,
        Ok(vec![clock(false, "2020-01-01T06:02:01Z")]),
        Ok(vec![identity()]),
    ]
}
fn wait_point_source(
    reply: crate::read::ReadResult<Vec<Rec>>,
) -> crate::telemetry::frozen::tests::Scripted<CounterRead> {
    crate::telemetry::frozen::tests::scripted(
        "mssql.wait-counters",
        point_reader(reply),
        CounterRead::Waits,
        &CollectionSubject::Database,
        &budget(),
        None,
    )
    .unwrap()
}

#[tokio::test]
async fn retiring_observation_does_not_verify_and_closes_the_held_reader_once() {
    let mut source = NativeOperational::with_io(
        FakeRead::new(vec![]).pause_on_query(1),
        &CollectionSubject::Database,
        &budget(),
        "fixture.invalid".into(),
        1433,
    )
    .unwrap();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), source.observe()).await.is_err());
    assert_eq!(source.query_count(), 1);
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.trace.close_count(), 1);
}

#[tokio::test]
async fn wait_snapshots_export_native_types_and_counter_semantics_with_per_source_closure() {
    let row = |wait: &str| {
        Rec::of(&[
            ("wait_type", Val::Text(wait.into())),
            ("waiting_tasks_count", Val::Int(3)),
            ("wait_time_ms", Val::Int(9_007_199_254_740_993)),
            ("signal_wait_time_ms", Val::Int(1)),
            ("max_wait_time_ms", Val::Int(10)),
        ])
    };
    let mut source = wait_point_source(Ok(vec![row("WRITELOG"), row("SLEEP_TASK")]));
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.coverage.records, 2);
    assert!(frame.coverage.complete_scope);
    let Some(CounterRows::Waits(records)) = frame.rows else { panic!("native wait counters") };
    assert_eq!(records.len(), 2);
    for counter in records {
        assert_eq!(counter.wait_time_ms.get(), 9_007_199_254_740_993);
    }
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 7);
}

#[tokio::test]
async fn failed_wait_counter_reads_preserve_unknown_coverage_without_claiming_a_clean_database() {
    let mut source = wait_point_source(Err(ReadError::Stopped(CollectionStop::RowLimit)));
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.coverage.records, 0);
    assert_eq!(frame.coverage.state, SourceState::Unavailable);
    assert_eq!(frame.coverage.stopped, Some(CollectionStop::RowLimit));
    assert!(!frame.coverage.complete_scope);
    assert!(frame.rows.is_none());
    assert!(source.verify().await.unwrap());
}

#[tokio::test]
async fn unassigned_queue_scope_preserves_raw_work_without_publishing_complete_database_absence() {
    let queued = replace(
        &culprit_mssql_knowledge::operations::reads::queues::fixture::row(),
        &[("unattributed_count", Val::Int(1))],
    );
    let budget = budget();
    let mut reader = FakeRead::new(vec![Ok(vec![pressure(false)]), Ok(vec![queued])]);
    let declaration = Capture::new(CollectionSubject::Database, budget, "fixture.invalid".into(), 1433, None);
    let (coverage, mut batches) = declaration
        .read_one_family(&mut reader, &database_context(), point::Family::Queue(QueueKind::WorkerTasks), true)
        .await
        .unwrap();
    assert_eq!(coverage.state, SourceState::Partial);
    assert!(!coverage.complete_scope);
    assert_eq!(coverage.records, 1);
    assert_eq!(batches.len(), 1);
    let batch = batches.pop().unwrap();
    let OperationalPopulation::Queue(sample) = batch.population else { panic!("queue") };
    assert_eq!(sample.count, Counter::new(0));
    assert_eq!(sample.unattributed_count, Counter::new(1));
}

pub(in crate::telemetry) fn settings_replies() -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    use crate::settings::tests::{database, options, scoped};
    let mut replies = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
    ];
    for row in [database(), scoped(), options()] {
        replies.extend([Ok(vec![pressure(false)]), Ok(vec![row])]);
    }
    replies.extend([Ok(vec![clock(true, "2020-01-01T06:02:01Z")]), Ok(vec![identity()])]);
    replies
}

fn settings_source(io: FakeRead, budget: CollectionBudget) -> crate::telemetry::FrozenCapture<SettingsRequest> {
    let opening = crate::telemetry::frozen::tests::opening(CollectionSubject::Database, budget);
    crate::telemetry::frozen::on_session(io, SettingsRequest, opening).unwrap()
}

#[tokio::test]
async fn settings_use_one_point_profile_with_source_coverage_and_stable_capture_ids() {
    use crate::settings::Kind;
    let budget = CollectionBudget { page_rows: 32, ..Default::default() };
    let mut source = settings_source(FakeRead::new(settings_replies()), budget);
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.values.len(), 46);
    assert_eq!(frame.coverage.len(), 4);
    assert_eq!(
        frame.coverage.iter().find(|row| row.source == Kind::Server.source().name).unwrap().state,
        SourceState::NotApplicable
    );
    let options = frame
        .values
        .iter()
        .filter(|value| value.catalog.source() == Kind::QueryStore.source().name)
        .map(|value| {
            assert_eq!(value.catalog.namespace(), Kind::QueryStore.catalog().namespace());
            assert_eq!(value.catalog.scope(), Kind::QueryStore.catalog().scope());
            (value.name.as_str(), value.nature)
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(options.len(), 21);
    assert_eq!(options, crate::query_store::options::fields().collect::<std::collections::BTreeMap<_, _>>());
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 11, "the expanded option roster shares the same native dispatch");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn settings_flattened_from_one_native_row_cannot_overrun_the_total_snapshot_budget() {
    let budget = CollectionBudget { max_snapshot_rows: 1, ..Default::default() };
    let mut replies = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
    ];
    for values in [vec![crate::settings::tests::database()], vec![], vec![crate::settings::tests::options()]] {
        replies.extend([Ok(vec![pressure(false)]), Ok(values)]);
    }
    replies.extend([Ok(vec![clock(true, "2020-01-01T06:02:01Z")]), Ok(vec![identity()])]);
    let mut source = settings_source(FakeRead::new(replies), budget);
    let frame = source.observe().await.unwrap();
    assert!(frame.values.is_empty());
    assert_eq!(frame.coverage[0].state, SourceState::Unavailable);
    assert_eq!(frame.coverage[0].stopped, Some(CollectionStop::RowLimit));
    assert!(!frame.coverage[0].complete_scope);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn slow_cache_profile_owns_its_counts_and_bytes_without_joining_fast_operational_reads() {
    let budget = budget();
    let mut source = crate::telemetry::query_plan::from_reader(
        point_reader(Ok(vec![culprit_mssql_knowledge::plan_cache::reads::summary::fixture::row()])),
        QueryPlanPoint::CacheSummary,
        budget.max_snapshot_rows,
        "fixture.invalid".into(),
        1433,
    );
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.sources.len(), 1);
    assert_eq!(frame.sources[0].records, 6);
    assert_eq!(frame.sources[0].source, crate::sources::PLAN_CACHE_USE.name);
    assert!(frame.sources[0].complete_scope);
    assert!(matches!(frame.rows, QueryPlanRows::CacheSummary(Some(_))));
    assert!(source.verify().await.unwrap());
    assert!(!point::families().iter().any(|family| family.source().name == crate::sources::PLAN_CACHE_USE.name));
}

/// In production the closing clock found no connection, and the denial was reported as a changed source.
#[tokio::test]
async fn a_denied_plan_cache_is_unavailable_and_the_capture_completes_on_its_own_connection() {
    let subject::Identity::Database { database, .. } = database_context() else { panic!("a database scope") };
    let target = culprit_protocol::CollectionTarget::Database(database);
    let approval = crate::telemetry::scripted_profile::builtin(target, SourcePartition::Target, Some(true), || true);
    let denied = FakeRead::new(point_replies(Err(refusal(ErrorCode::PermissionDenied, 300))));
    let mut source =
        query_plan(denied.with_generation(1).with_binding(approval.guard().clone()), QueryPlanPoint::CacheSummary);
    let frame = source.observe().await.unwrap();
    let [coverage] = frame.sources.as_slice() else { panic!("one source") };
    assert_eq!((coverage.state, coverage.error_code), (SourceState::Unavailable, Some(ErrorCode::PermissionDenied)));
    assert!(matches!(frame.rows, QueryPlanRows::CacheSummary(None)), "a denied counter is never zero");
    assert!(source.verify().await.unwrap());
}

/// In production the closing clock found no connection, and the denial was reported as a changed source.
#[tokio::test]
async fn a_denied_plan_cache_is_unavailable_and_the_capture_completes_on_its_own_connection() {
    let subject::Identity::Database { database, .. } = database_context() else { panic!("a database scope") };
    let target = culprit_protocol::CollectionTarget::Database(database);
    let approval = crate::telemetry::scripted_profile::builtin(target, SourcePartition::Target, Some(true), || true);
    let budget = budget();
    let mut source = crate::telemetry::query_plan::from_reader(
        point_reader(Err(refusal(ErrorCode::PermissionDenied, 300)))
            .with_generation(1)
            .with_binding(approval.guard().clone()),
        QueryPlanPoint::CacheSummary,
        budget.max_snapshot_rows,
        "fixture.invalid".into(),
        1433,
    );
    let frame = source.observe().await.unwrap();
    let [coverage] = frame.sources.as_slice() else { panic!("one source") };
    assert_eq!((coverage.state, coverage.error_code), (SourceState::Unavailable, Some(ErrorCode::PermissionDenied)));
    assert!(matches!(frame.rows, QueryPlanRows::CacheSummary(None)), "a denied counter is never zero");
    assert!(source.verify().await.unwrap());
}

#[tokio::test]
async fn a_failed_tuning_source_preserves_successful_siblings_and_their_individual_coverage() {
    use crate::query_store::tuning::native::tests::{forced_row, layout_row, option_row};
    let budget = crate::telemetry::query_plan::tuning_budget(&budget());
    let replies = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
        Ok(vec![pressure(false)]),
        Ok(vec![layout_row()]),
        Ok(vec![pressure(false)]),
        Ok(vec![option_row()]),
        Ok(vec![pressure(false)]),
        Err(refusal(ErrorCode::PermissionDenied, 300)),
        Ok(vec![pressure(false)]),
        Ok(vec![forced_row()]),
        Ok(vec![pressure(false)]),
        Ok(vec![]),
        Ok(vec![clock(true, "2020-01-01T06:02:01Z")]),
        Ok(vec![identity()]),
    ];
    let mut source = crate::telemetry::query_plan::from_reader(
        FakeRead::new(replies),
        QueryPlanPoint::Tuning,
        budget.max_snapshot_rows,
        "fixture.invalid".into(),
        1433,
    );
    let frame = source.observe().await.unwrap();
    let QueryPlanRows::Tuning(rows) = frame.rows else { panic!("tuning rows") };
    assert_eq!(rows.len(), 2);
    assert_eq!(frame.sources.len(), 4);
    assert_eq!(frame.sources[1].state, SourceState::Unavailable);
    assert!(!frame.sources[1].complete_scope);
    assert_eq!(frame.sources[3].state, SourceState::Empty);
    assert!(frame.sources[3].complete_scope);
    assert!(source.verify().await.unwrap());
}

#[tokio::test]
async fn failed_tuning_layout_never_retries_metadata_or_runs_unusable_source_or_pressure_queries() {
    let budget = crate::telemetry::query_plan::tuning_budget(&budget());
    let replies = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
        Ok(vec![pressure(false)]),
        Err(refusal(ErrorCode::PermissionDenied, 300)),
        Ok(vec![clock(true, "2020-01-01T06:02:01Z")]),
        Ok(vec![identity()]),
    ];
    let mut source = crate::telemetry::query_plan::from_reader(
        FakeRead::new(replies),
        QueryPlanPoint::Tuning,
        budget.max_snapshot_rows,
        "fixture.invalid".into(),
        1433,
    );
    let frame = source.observe().await.unwrap();
    let QueryPlanRows::Tuning(rows) = frame.rows else { panic!("tuning rows") };
    assert!(rows.is_empty());
    assert_eq!(frame.sources.len(), 4);
    assert!(frame.sources.iter().all(|source| source.state == SourceState::Unavailable && !source.complete_scope));
    assert_eq!(source.query_count(), 6);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 7);
}

fn terminal_failures() -> Vec<Error> {
    [
        CollectionStop::TimedOut,
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::QueryLimit,
        CollectionStop::ByteLimit,
        CollectionStop::PageLimit,
        CollectionStop::Pressure,
        CollectionStop::PressureUnavailable,
        CollectionStop::SourceChanged,
    ]
    .into_iter()
    .map(CollectionStop::error)
    .chain(
        [ErrorCode::Timeout, ErrorCode::AuthFailed, ErrorCode::ConnectionFailed]
            .into_iter()
            .map(|code| Error::new(code, "fixture native read failed")),
    )
    .collect()
}

#[tokio::test]
async fn terminal_instance_reads_stop_before_sibling_sources_and_cannot_publish_staged_records() {
    use crate::instance::test_support::{epoch, metadata};
    let subject = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: culprit_mssql_knowledge::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine"),
            native: NativeIdentity::new("fixture-machine\\NATIVE").qualified("kind", "sql-server-instance"),
        },
    };
    for error in terminal_failures() {
        let mut source = NativeOperational::with_io(
            FakeRead::new(vec![
                Ok(vec![metadata()]),
                Ok(vec![epoch(100)]),
                Ok(vec![clock(false, "2020-01-01T06:02:00Z")]),
                Ok(vec![space_row()]),
                Err(ReadError::Source(error.clone())),
            ]),
            &subject,
            &budget(),
            "unused-member-route.invalid".into(),
            1433,
        )
        .unwrap();
        let actual = source.observe().await.err().unwrap();
        assert_eq!(actual.code, error.code);
        assert_eq!(actual.detail, error.detail);

        assert!(source.verify().await.is_err());
        assert_eq!(source.query_count(), 5, "no sibling, clock, pressure or identity query follows the stop");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.trace.close_count(), 1);
    }
}

#[tokio::test]
async fn terminal_tuning_layout_reads_stop_before_follow_up_sources_or_verification_queries() {
    let budget = crate::telemetry::query_plan::tuning_budget(&budget());
    for error in terminal_failures() {
        let mut source = crate::telemetry::query_plan::from_reader(
            FakeRead::new(vec![
                Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
                Ok(vec![identity()]),
                Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
                Ok(vec![pressure(false)]),
                Err(ReadError::Source(error.clone())),
            ]),
            QueryPlanPoint::Tuning,
            budget.max_snapshot_rows,
            "fixture.invalid".into(),
            1433,
        );
        let actual = source.observe().await.err().unwrap();
        assert_eq!(actual.code, error.code);
        assert_eq!(actual.detail, error.detail);
        assert!(source.verify().await.is_err());
        assert_eq!(source.query_count(), 5);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn terminal_optional_index_associations_stop_before_the_final_clock_and_identity_queries() {
    let budget = crate::telemetry::streamed::catalog_budget(&budget());
    for error in terminal_failures() {
        let mut source = crate::telemetry::missing_indexes::from_reader(
            FakeRead::new(vec![
                Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
                Ok(vec![identity()]),
                Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
                Ok(vec![pressure(false)]),
                Ok(vec![culprit_mssql_knowledge::catalog::reads::missing_indexes::fixture::row()]),
                Err(ReadError::Source(error.clone())),
            ]),
            &budget,
            "fixture.invalid".into(),
            1433,
        );
        let actual = source.observe().await.err().unwrap();
        assert_eq!(actual.code, error.code);
        assert_eq!(actual.detail, error.detail);
        assert!(source.verify().await.is_err());
        assert_eq!(source.query_count(), 6);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn total_snapshot_row_exhaustion_stops_without_another_native_probe_or_final_clock() {
    let budget = CollectionBudget { max_snapshot_rows: 1, ..budget() };
    let mut source = NativeOperational::with_io(
        FakeRead::new(vec![
            Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
            Ok(vec![identity()]),
            Ok(vec![property_clock(true, "2020-01-01T06:02:00Z")]),
            Ok(vec![pressure(false)]),
            Ok(vec![space_row()]),
        ]),
        &CollectionSubject::Database,
        &budget,
        "fixture.invalid".into(),
        1433,
    )
    .unwrap();
    assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::RowLimit);

    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), 3);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

mod configured_log_rates;

#[tokio::test]
async fn selected_operational_properties_share_the_first_clock_dispatch_and_keep_native_state_separate() {
    let mut source = source(true, false, identity());
    let frame = source.observe().await.unwrap();
    let coverage = frame.sources.iter().find(|row| row.source == DATABASE_PROPERTIES_SOURCE).unwrap();
    assert_eq!(coverage.records, 1);
    let OperationalPopulation::DatabaseProperties(point) = &frame.batches[0].population else { panic!() };
    assert_eq!(point.database, "sample");
    assert_eq!(point.catalog_state.code, Some(0));
    assert_eq!(point.catalog_read_only, Some(false));
    assert_eq!(source.trace.calls().iter().filter(|call| call.sql == crate::database_properties::query()).count(), 1);
    assert_eq!(
        source.trace.calls().iter().filter(|call| call.sql == culprit_mssql_knowledge::session::CLOCK).count(),
        1,
        "only final clock remains the ordinary clock statement"
    );
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn hidden_optional_database_properties_keep_the_original_clock_and_other_operational_sources() {
    // The dynamic batch's permission catch returns the native clock without a fabricated catalog point.
    let properties = Rec::of(&[
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("metadata_visibility", Val::Int(1)),
        ("selected_database", Val::Text("sample".into())),
        ("property_error_number", Val::Int(229)),
    ]);
    let mut source = source_with_properties(true, false, identity(), identity(), properties);
    let frame = source.observe().await.unwrap();
    let coverage = frame.sources.iter().find(|row| row.source == DATABASE_PROPERTIES_SOURCE).unwrap();
    assert_eq!(coverage.state, SourceState::Unavailable);
    assert_eq!(coverage.records, 0);
    assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(record_count(&frame), 10);
    assert_eq!(frame.context.observed_from, canonical_time("2020-01-01T06:02:00Z").unwrap());
    assert!(frame.sources.iter().any(|row| row.state == SourceState::Collected));
    assert_eq!(source.trace.calls().iter().filter(|call| call.sql == crate::database_properties::query()).count(), 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

//! Same native readers and full caller accounting; local ownership cannot manufacture global or cross-database scope.
use super::*;
use crate::resources::test_support::refusal;
use culprit_model::measurement::CounterUnit;
use culprit_mssql_knowledge::cleanup::capture::CleanupRow;
use culprit_mssql_knowledge::operations::reads::fixture::space_row;

const PROPERTIES: usize = 4;
const LOG_READ: usize = 6;
const SEQUENCES_READ: usize = 10;
const IO_READ: usize = 12;
const VERSION_READ: usize = 14;
const PVS_LAYOUT: usize = 16;
const PVS_ADR: usize = 17;
const PVS_READ: usize = 18;
const FULL_READER_QUERIES: u32 = 23;
const FULL_TOTAL_QUERIES: u32 = FULL_READER_QUERIES + 1;
const OPERATIONAL_SOURCES: [&str; 7] = [
    crate::sources::DATABASE_PROPERTIES.name,
    crate::sources::LOG_CAPACITY.name,
    crate::sources::FILE_CAPACITY.name,
    crate::sources::SEQUENCE_CAPACITY.name,
    crate::sources::FILE_LATENCY.name,
    crate::sources::VERSION_STORE.name,
    crate::sources::PERSISTENT_VERSION_STORE.name,
];
fn log_row() -> Rec {
    replace(&space_row(), &[("database_name", Val::Text("shop".into()))])
}
fn io_rows(edition: i64) -> Vec<Rec> {
    let row = replace(
        &culprit_mssql_knowledge::resources::reads::storage_io::fixture::storage_io_row(),
        &[("database_id", Val::Int(7)), ("engine_edition", Val::Int(edition))],
    );
    let log = replace(&row, &[("file_id", Val::Int(2)), ("native_type", Val::Text("1".into()))]);
    vec![row, log]
}
fn version_row() -> Rec {
    Rec::of(&[
        ("native_rows", Val::Int(1)),
        ("known_rows", Val::Int(1)),
        ("reserved_space_kb", Val::Int(9_007_199_254_740_993)),
    ])
}
pub(super) fn full_replies(edition: i64, writable: bool) -> Vec<ReadResult<Vec<Rec>>> {
    let mut rows = replies(edition, writable);
    rows[PROPERTIES] = Ok(vec![properties(edition, 0)]);
    rows[LOG_READ] = Ok(vec![log_row()]);
    rows[SEQUENCES_READ] = Ok(vec![super::super::super::tests::sequence_row()]);
    rows[IO_READ] = Ok(io_rows(edition));
    rows[VERSION_READ] = Ok(vec![version_row()]);
    rows[PVS_LAYOUT] =
        Ok(vec![culprit_mssql_knowledge::operations::reads::version_store::persistent::fixture::layout(
            edition,
            if edition == 8 { 12 } else { 16 },
            1,
            1,
        )]);
    rows.insert(PVS_ADR, Ok(vec![Rec::of(&[("adr", Val::Int(1))])]));
    rows.insert(
        PVS_READ,
        Ok(vec![culprit_mssql_knowledge::operations::reads::version_store::persistent::fixture::row()]),
    );
    rows
}
fn full_budget() -> CollectionBudget {
    CollectionBudget { max_queries: FULL_TOTAL_QUERIES, ..budget() }
}
fn source_state<'a>(frame: &'a OperationalFrame, source: &str) -> &'a StateSourceCoverage {
    frame.sources.iter().find(|coverage| coverage.source == source).unwrap()
}

#[tokio::test]
async fn boxed_and_mi_log_io_and_version_families_share_the_existing_native_readers_and_local_owner() {
    for (edition, writable) in [(2, true), (3, true), (4, true), (8, true), (3, false), (8, false)] {
        let mut source = file_source(full_replies(edition, writable), &full_budget());
        let frame = source.observe().await.unwrap();
        assert!(frame.context.has_qualified_local_owner());
        assert!(frame.context.target.database().unwrap().incarnation.is_none());
        assert_eq!(frame.context.database_writable, Some(writable));
        for name in OPERATIONAL_SOURCES {
            let coverage = source_state(&frame, name);
            assert_eq!(coverage.state, SourceState::Collected, "{name} edition {edition}");
            assert!(coverage.complete_scope && coverage.records > 0);
        }
        for coverage in &frame.sources {
            if !OPERATIONAL_SOURCES.contains(&coverage.source.as_str()) {
                assert_eq!(
                    (coverage.state, coverage.error_code),
                    (SourceState::Unavailable, Some(ErrorCode::Unsupported))
                );
            }
        }
        assert_eq!(record_count(&frame), 10);
        for batch in &frame.batches {
            if let OperationalPopulation::Files(files) = &batch.population {
                for file in files {
                    assert_eq!(file.scope, FileScope::Database);
                    assert_eq!(file.reset, ResetMarker::Unknown, "a point cannot manufacture a native interval reset");
                }
            }
        }
        assert!(source.verify().await.unwrap());
        assert_eq!(source.query_count(), FULL_READER_QUERIES);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.trace.close_count(), 1);
        let mut ordinary = FakeRead::new(vec![
            Ok(vec![log_row()]),
            Ok(io_rows(edition)),
            Ok(vec![version_row()]),
            Ok(vec![culprit_mssql_knowledge::operations::reads::version_store::persistent::fixture::layout(
                edition,
                if edition == 8 { 12 } else { 16 },
                1,
                1,
            )]),
            Ok(vec![Rec::of(&[("adr", Val::Int(1))])]),
            Ok(vec![culprit_mssql_knowledge::operations::reads::version_store::persistent::fixture::row()]),
        ]);
        let OperationalRows::Spaces(expected_log) =
            crate::operations::native::read(&mut ordinary, crate::operations::native::Kind::Log, 500).await.unwrap()
        else {
            panic!()
        };
        let expected_io =
            crate::storage_io::read(&mut ordinary, crate::storage_io::Selection::Database, 500).await.unwrap();
        let expected_version =
            culprit_mssql_knowledge::operations::reads::version_store::read(&mut ordinary).await.unwrap();
        let expected_persistent =
            culprit_mssql_knowledge::operations::reads::version_store::persistent::read(&mut ordinary)
                .await
                .unwrap()
                .unwrap();
        let log_batch = frame.batches.iter().find(|batch| batch.source == crate::sources::LOG_CAPACITY.name).unwrap();
        let OperationalPopulation::Storage(log_rows) = &log_batch.population else { panic!() };
        let OperationalRows::Spaces(actual_log) = log_rows.as_ref() else { panic!() };
        assert_eq!(actual_log.len(), expected_log.len());
        assert_eq!((&actual_log[0].key, &actual_log[0].space), (&expected_log[0].key, &expected_log[0].space));

        let io_batch = frame.batches.iter().find(|batch| batch.source == crate::sources::FILE_LATENCY.name).unwrap();
        let OperationalPopulation::Files(actual_io) = &io_batch.population else { panic!() };
        assert_eq!(actual_io, &expected_io, "dispatch must not copy or alter the scan's native decoder");

        let version_batch =
            frame.batches.iter().find(|batch| batch.source == crate::sources::VERSION_STORE.name).unwrap();
        let OperationalPopulation::Cleanup(version_row) = &version_batch.population else { panic!() };
        let CleanupRow::Tempdb(actual_version) = version_row.as_ref() else { panic!() };
        assert_eq!(actual_version, &expected_version);
        assert_eq!(actual_version.value.integer(), Some(9_007_199_254_740_993));
        assert_eq!(
            (actual_version.scope, actual_version.unit, &actual_version.reset),
            (MeasurementScope::Database, CounterUnit::Kibibytes, &ResetMarker::Unknown)
        );

        let pvs_batch =
            frame.batches.iter().find(|batch| batch.source == crate::sources::PERSISTENT_VERSION_STORE.name).unwrap();
        let OperationalPopulation::Cleanup(pvs_row) = &pvs_batch.population else { panic!() };
        let CleanupRow::Persistent(actual_pvs) = pvs_row.as_ref() else { panic!() };
        assert_eq!(actual_pvs.as_ref(), &expected_persistent);

        for (source_index, ordinary_index) in
            [(LOG_READ, 0), (IO_READ, 1), (VERSION_READ, 2), (PVS_LAYOUT, 3), (PVS_ADR, 4), (PVS_READ, 5)]
        {
            assert_eq!(source.trace.calls()[source_index].sql, ordinary.calls[ordinary_index].sql);
        }
        assert!(source.trace.calls().iter().all(|call| !call.sql.contains("sys.dm_io_virtual_file_stats(NULL")));
    }
}

#[tokio::test]
async fn unknown_or_disabled_versions_remain_distinct_from_observed_zero_and_independent_sources() {
    for case in ["permission", "null", "disabled", "missing-layout", "pvs-null"] {
        let mut replies = full_replies(3, true);
        match case {
            "permission" => replies[VERSION_READ] = Err(refusal(ErrorCode::PermissionDenied, 300)),
            "null" => replies[VERSION_READ] = Ok(vec![replace(&version_row(), &[("reserved_space_kb", Val::Null)])]),
            "disabled" => {
                replies[PVS_ADR] = Ok(vec![Rec::of(&[("adr", Val::Int(0))])]);
                let _ = replies.remove(PVS_READ);
            }
            "missing-layout" => {
                replies[PVS_LAYOUT] =
                    Ok(vec![culprit_mssql_knowledge::operations::reads::version_store::persistent::fixture::layout(
                        3, 16, 0, 1,
                    )]);
                replies.drain(PVS_ADR..=PVS_READ);
            }
            "pvs-null" => {
                replies[PVS_READ] = Ok(vec![replace(
                    &culprit_mssql_knowledge::operations::reads::version_store::persistent::fixture::row(),
                    &[("persistent_version_store_size_kb", Val::Null)],
                )])
            }
            _ => unreachable!(),
        }
        let mut source = file_source(replies, &full_budget());
        let frame = source.observe().await.unwrap();
        for name in
            [crate::sources::LOG_CAPACITY.name, crate::sources::FILE_CAPACITY.name, crate::sources::FILE_LATENCY.name]
        {
            assert_eq!(source_state(&frame, name).state, SourceState::Collected, "{case}");
        }
        if matches!(case, "permission" | "null") {
            let coverage = source_state(&frame, crate::sources::VERSION_STORE.name);
            assert_eq!(coverage.state, SourceState::Unavailable);
            assert!(!coverage.complete_scope);
            assert!(frame.batches.iter().all(|batch| batch.source != crate::sources::VERSION_STORE.name));
        }
        if case == "disabled" {
            assert_eq!(
                source_state(&frame, crate::sources::PERSISTENT_VERSION_STORE.name).state,
                SourceState::NotApplicable
            );
        }
        if case == "missing-layout" {
            let coverage = source_state(&frame, crate::sources::PERSISTENT_VERSION_STORE.name);
            assert_eq!(coverage.state, SourceState::Unavailable);
            assert_eq!(coverage.stopped, Some(CollectionStop::SourceUnavailable));
        }
        if case == "pvs-null" {
            let batch = frame
                .batches
                .iter()
                .find(|batch| batch.source == crate::sources::PERSISTENT_VERSION_STORE.name)
                .unwrap();
            let OperationalPopulation::Cleanup(row) = &batch.population else { panic!() };
            let CleanupRow::Persistent(sample) = row.as_ref() else { panic!() };
            assert_eq!(sample.off_row_kibibytes, None);
            assert!(culprit_mssql_knowledge::operations::persistent_versions::off_row_signal(sample).is_none());
        }
        assert!(source.verify().await.unwrap(), "{case}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let mut replies = full_replies(8, false);
    replies[VERSION_READ] = Ok(vec![Rec::of(&[
        ("native_rows", Val::Int(0)),
        ("known_rows", Val::Int(0)),
        ("reserved_space_kb", Val::Null),
    ])]);
    let mut source = file_source(replies, &full_budget());
    let frame = source.observe().await.unwrap();
    assert_eq!(source_state(&frame, crate::sources::VERSION_STORE.name).state, SourceState::Collected);
    let batch = frame.batches.iter().find(|batch| batch.source == crate::sources::VERSION_STORE.name).unwrap();
    let OperationalPopulation::Cleanup(row) = &batch.population else { panic!() };
    let CleanupRow::Tempdb(counter) = row.as_ref() else { panic!() };
    assert_eq!(
        counter.value.integer(),
        Some(0),
        "the existing aggregate's known empty population alone establishes zero"
    );
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn foreign_log_or_file_database_and_shared_io_never_cross_the_local_original() {
    for (ordinal, row) in [
        (LOG_READ, replace(&log_row(), &[("database_name", Val::Text("foreign".into()))])),
        (IO_READ, replace(&io_rows(3)[0], &[("database_id", Val::Int(8))])),
        (IO_READ, replace(&io_rows(3)[0], &[("database_name", Val::Text("foreign".into()))])),
        (IO_READ, replace(&io_rows(3)[0], &[("shared", Val::Int(1))])),
    ] {
        let mut replies = full_replies(3, true);
        replies[ordinal] = Ok(vec![row]);
        let mut source = file_source(replies, &full_budget());
        assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::SourceChanged);
        assert_eq!(source.query_count(), ordinal as u32 + 1);
        assert!(source.verify().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let mut replies = full_replies(3, true);
    replies[IO_READ] = Ok(vec![replace(&io_rows(3)[0], &[("database_name", Val::Null), ("file_name", Val::Null)])]);
    let mut source = file_source(replies, &full_budget());
    let frame = source.observe().await.unwrap();
    let batch = frame.batches.iter().find(|batch| batch.source == crate::sources::FILE_LATENCY.name).unwrap();
    let OperationalPopulation::Files(files) = &batch.population else { panic!() };
    let file = &files[0];
    assert_eq!(file.native_database_id, "7");
    assert_eq!(file.database, None);
    assert_eq!(file.native_name, None);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn each_added_native_phase_keeps_first_error_retirement_and_no_later_dispatch() {
    for ordinal in [PROPERTIES, LOG_READ, SEQUENCES_READ, IO_READ, VERSION_READ, PVS_LAYOUT, PVS_ADR, PVS_READ] {
        for (stop, changed) in [
            (CollectionStop::Cancelled, false),
            (CollectionStop::TimedOut, false),
            (CollectionStop::CancellationUnconfirmed, false),
            (CollectionStop::SourceUnavailable, true),
        ] {
            let mut replies = full_replies(3, true);
            let original = if changed {
                Error::new(ErrorCode::PermissionDenied, "controlled original family failure")
            } else {
                stop.error()
            };
            replies[ordinal] = Err(ReadError::Source(original.clone()));
            let mut source = file_source(replies, &full_budget());
            if changed {
                source.trace.change_generation_at(ordinal as u32 + 1);
            }
            if stop == CollectionStop::CancellationUnconfirmed {
                source.trace.unconfirmed_shutdown();
            }
            let error = source.observe().await.err().unwrap();
            assert_eq!((error.code, error.detail, error.message), (original.code, original.detail, original.message));
            assert_eq!(source.query_count(), ordinal as u32 + 1);
            assert!(source.verify().await.is_err());
            assert_eq!(
                source.close().await,
                if stop == CollectionStop::CancellationUnconfirmed {
                    SourceShutdown::Unconfirmed
                } else {
                    SourceShutdown::Quiescent
                }
            );
        }
    }
}

#[tokio::test]
async fn exact_total_includes_setup_and_stricter_caller_cannot_receive_a_verified_original() {
    let mut budget = full_budget();
    budget.max_queries = FULL_TOTAL_QUERIES - 1;
    let mut source = file_source(full_replies(8, true), &budget);
    source.observe().await.unwrap();
    assert_eq!(CollectionStop::from_error(&source.verify().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), FULL_READER_QUERIES - 1);
    let calls = source.query_count();
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), calls);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    for ordinal in [PROPERTIES, LOG_READ, SEQUENCES_READ, IO_READ, VERSION_READ, PVS_READ] {
        let mut source = file_source(full_replies(3, true), &full_budget());
        source.trace.pause_on_query(ordinal + 1);
        let mut task = Box::pin(source.observe());
        std::future::poll_fn(|context| match task.as_mut().poll(context) {
            std::task::Poll::Pending => std::task::Poll::Ready(()),
            std::task::Poll::Ready(_) => panic!("the original native phase must remain held"),
        })
        .await;
        drop(task);
        assert_eq!(source.query_count(), ordinal as u32 + 1);
        assert!(source.verify().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.trace.close_count(), 1);
    }
}

/// A login that may not see the objects of a database has to know that a sequence can be near its end. The server itself only
/// leaves the row out.
#[tokio::test]
async fn a_login_without_the_right_to_the_objects_hears_that_sequences_are_missing() {
    let mut replies = full_replies(3, true);
    let blind = [("metadata_visibility", Val::Int(0))];
    replies[PROPERTIES] = Ok(vec![replace(&properties(3, 0), &blind)]);
    replies.drain(SEQUENCES_READ - 1..=SEQUENCES_READ);
    let mut source = file_source(replies, &full_budget());
    let frame = source.observe().await.unwrap();
    let sequences = source_state(&frame, crate::sources::SEQUENCE_CAPACITY.name);
    assert_eq!((sequences.state, sequences.error_code), (SourceState::Unavailable, Some(ErrorCode::PermissionDenied)));
    let right = sequences.missing_rows_message().map(|text| text.render()).unwrap_or_default();
    assert!(right.contains("VIEW DEFINITION") || right.contains("VIEW ANY DEFINITION"), "{right}");
    for name in [crate::sources::DATABASE_PROPERTIES.name, crate::sources::FILE_LATENCY.name] {
        assert_eq!(source_state(&frame, name).state, SourceState::Collected, "{name}");
    }
    assert!(source.trace.calls().iter().all(|call| !call.sql.contains("sys.sequences")));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[test]
fn local_operational_admits_only_its_native_families_within_the_caller_budget() {
    let families = point::families().into_iter().filter(|family| family.read_elsewhere().is_none());
    let admitted =
        std::iter::once(crate::sources::DATABASE_PROPERTIES.name).chain(families.map(|family| family.source().name));
    assert_eq!(admitted.collect::<Vec<_>>(), OPERATIONAL_SOURCES);
    let limits = native_budget(&CollectionSubject::Database, &CollectionBudget::upper_limits());
    for max_queries in [1, 7, FULL_TOTAL_QUERIES - 1, FULL_TOTAL_QUERIES, limits.max_queries] {
        let mut caller = native_budget(&CollectionSubject::Database, &full_budget());
        caller.max_queries = max_queries;
        assert_eq!(
            native_budget(&CollectionSubject::Database, &caller),
            caller,
            "local routing must not widen or replace a caller ceiling"
        );
    }
}

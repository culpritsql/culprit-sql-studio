//! Local file-census refusals retain their native premises while independent Operational readers report unavailable.
use super::super::*;
use crate::instance::test_support::{epoch, metadata_of};
use crate::read::ReadResult;
use crate::resources::test_support::refusal;
use crate::resources::test_support::{FakeRead, replace};
use crate::value::{Rec, Val};
use culprit_model::Counter;
use culprit_mssql_knowledge::operations::reads::fixture::files;
use culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row;
use culprit_mssql_knowledge::{operations::storage::OperationalRows, resources::files::StorageFileSizeBasis};
use std::future::Future;

const FROM: &str = "2020-01-01T06:02:00Z";
const UNTIL: &str = "2020-01-01T06:02:01Z";
const FINAL: &str = "2020-01-01T06:03:00Z";
const FILE_ADMISSION: usize = 7;
const FILE_READ: usize = 8;
const CLOSING_CLOCK: usize = 17;
const FINAL_PLATFORM: usize = 18;
const FINAL_EPOCH: usize = 19;
const FINAL_AUTHORITY: usize = 20;
const READER_QUERIES: u32 = 21;
mod families;

fn budget() -> CollectionBudget {
    CollectionBudget { page_rows: 2, ..Default::default() }
}
fn authority(edition: i64, at: &str, writable: bool) -> Rec {
    replace(
        &culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(edition),
        &[
            ("observed_at", Val::Text(at.into())),
            ("updateability", Val::Text(if writable { "READ_WRITE" } else { "READ_ONLY" }.into())),
        ],
    )
}
fn platform(edition: i64) -> Rec {
    metadata_of(edition)
}
/// The properties of the database and its clock. With an `error` the server gave only the clock.
fn properties(edition: i64, error: i64) -> Rec {
    let (name, id) = (Val::Text("shop".into()), Val::Int(7));
    let values = [
        ("property_error_number", Val::Int(error)),
        ("database_name", name.clone()),
        ("selected_database", name),
        ("selected_database_id", id.clone()),
        ("catalog_database_id", id.clone()),
        ("local_role_catalog_id", id),
        ("native_engine_edition", Val::Int(edition)),
    ];
    replace(&super::super::tests::property_clock(true, FROM), &values)
}
fn replies(edition: i64, writable: bool) -> Vec<ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(edition)), ("configured_log_rate_capability", Val::Int(0))])]),
        Ok(vec![platform(edition)]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority(edition, "2020-01-01T06:00:00Z", writable)]),
        Ok(vec![properties(edition, 208)]),
        Ok(vec![replace(&instance_pressure_row(), &[("observed_at", Val::Text(FROM.into()))])]),
        unsupported_family(),
        Ok(vec![replace(&instance_pressure_row(), &[("observed_at", Val::Text(FROM.into()))])]),
        Ok(files("shop", 7)),
        Ok(vec![replace(&instance_pressure_row(), &[("observed_at", Val::Text(FROM.into()))])]),
        unsupported_family(),
        Ok(vec![replace(&instance_pressure_row(), &[("observed_at", Val::Text(FROM.into()))])]),
        unsupported_family(),
        Ok(vec![replace(&instance_pressure_row(), &[("observed_at", Val::Text(FROM.into()))])]),
        unsupported_family(),
        Ok(vec![replace(&instance_pressure_row(), &[("observed_at", Val::Text(FROM.into()))])]),
        unsupported_family(),
        Ok(vec![super::super::tests::clock(true, UNTIL)]),
        Ok(vec![platform(edition)]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority(edition, FINAL, writable)]),
    ]
}
fn unsupported_family() -> ReadResult<Vec<Rec>> {
    Err(refusal(ErrorCode::Unsupported, 40515))
}
fn file_source(rows: Vec<ReadResult<Vec<Rec>>>, budget: &CollectionBudget) -> NativeOperational {
    operational(FakeRead::new(rows).with_generation(1), &CollectionSubject::Database, budget).unwrap()
}
fn coverage(frame: &OperationalFrame) -> &StateSourceCoverage {
    frame.sources.iter().find(|source| source.source == crate::sources::FILE_CAPACITY.name).unwrap()
}
fn record_count(frame: &OperationalFrame) -> usize {
    frame.batches.iter().map(|batch| batch.population.record_count()).sum()
}

#[tokio::test]
async fn boxed_and_managed_instance_files_keep_local_only_owner_and_one_existing_decoder() {
    for (edition, writable) in [(2, true), (3, true), (4, true), (8, true), (3, false), (8, false)] {
        let mut source = file_source(replies(edition, writable), &budget());
        let frame = source.observe().await.unwrap();
        assert!(frame.context.has_qualified_local_owner(), "edition {edition}, writable {writable}");
        assert!(frame.context.target.database().unwrap().incarnation.is_none());
        assert_eq!(frame.context.database_writable, Some(writable));
        assert_eq!(record_count(&frame), 3);
        assert_eq!((coverage(&frame).state, coverage(&frame).complete_scope), (SourceState::Collected, true));
        assert!(frame.sources.iter().filter(|source| source.source != crate::sources::FILE_CAPACITY.name).all(
            |source| source.state == SourceState::Unavailable && source.error_code == Some(ErrorCode::Unsupported)
        ));
        let mut baseline = FakeRead::new(vec![Ok(files("shop", 7))]);
        let OperationalRows::Files { spaces: expected_spaces, files: expected_files, .. } =
            crate::operations::native::read(&mut baseline, crate::operations::native::Kind::Filegroups, 500)
                .await
                .unwrap()
        else {
            panic!()
        };
        assert_eq!(frame.batches.len(), 1);
        let OperationalPopulation::Storage(actual_rows) = &frame.batches[0].population else { panic!() };
        let OperationalRows::Files { spaces: actual_spaces, files: actual_files, .. } = actual_rows.as_ref() else {
            panic!()
        };
        assert_eq!(actual_files, &expected_files, "qualification must not replace the normal file decoder");
        assert_eq!(actual_spaces.len(), expected_spaces.len());
        for (actual, expected) in actual_spaces.iter().zip(&expected_spaces) {
            assert_eq!((&actual.key, &actual.space), (&expected.key, &expected.space));
        }
        assert!(source.verify().await.unwrap());
        assert_eq!(source.query_count(), READER_QUERIES);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.trace.close_count(), 1);
        assert_eq!(source.trace.calls()[FILE_READ].sql, baseline.calls[0].sql);
        let most = native_budget(&CollectionSubject::Database, &budget()).max_snapshot_rows as usize;
        assert_eq!(source.trace.calls()[FILE_READ].limit, most + 1);
        // This fake records templates before dispatch. The shared ReadQuery owner marks every buffered and
        // streaming monitoring batch; its fixture_dispatch_tests pin the actual wire provenance.
        assert!(source.trace.calls().iter().all(|call| !call.sql.contains("sys.master_files")
            && !call.sql.contains("FROM sys.dm_user_db_resource_governance")));
        assert_eq!(
            source.trace.calls().iter().filter(|call| call.sql.contains("FROM sys.dm_db_log_space_usage")).count(),
            1
        );
        assert_eq!(
            source
                .trace
                .calls()
                .iter()
                .filter(|call| call.sql.contains("sys.dm_io_virtual_file_stats(DB_ID(), NULL)"))
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn absent_role_native_generation_or_unsupported_platform_never_reads_files() {
    for changes in [
        vec![("updateability", Val::Null)],
        vec![("database_guid", Val::Null)],
        vec![("recovery_fork_guid", Val::Null)],
        vec![("database_file_guid", Val::Null)],
    ] {
        let mut rows = replies(3, true);
        rows[3] = Ok(vec![replace(&authority(3, FROM, true), &changes)]);
        let mut source = file_source(rows, &budget());
        let error = source.observe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
        assert_eq!(source.query_count(), 4);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    for (edition, major) in [(6, "16"), (3, "10")] {
        let mut rows = replies(edition, true);
        rows[1] = Ok(vec![replace(&platform(edition), &[("major", Val::Text(major.into()))])]);
        let mut source = file_source(rows, &budget());
        assert_eq!(source.observe().await.err().unwrap().code, ErrorCode::Unsupported);
        assert_eq!(source.query_count(), 2);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn foreign_database_file_or_group_never_survives_the_original_source_guard() {
    for (index, change, expected) in [
        (1, ("database_id", Val::Int(8)), CollectionStop::SourceChanged),
        (0, ("database_name", Val::Text("foreign".into())), CollectionStop::SourceChanged),
        (1, ("database_name", Val::Text("foreign".into())), CollectionStop::SourceChanged),
        (2, ("native_id", Val::Int(1)), CollectionStop::InvalidPage),
    ] {
        let mut native = files("shop", 7);
        native[index] = replace(&native[index], &[change]);
        let mut rows = replies(3, true);
        rows[FILE_READ] = Ok(native);
        let mut source = file_source(rows, &budget());
        let result = source.observe().await;
        if expected == CollectionStop::SourceChanged {
            assert_eq!(CollectionStop::from_error(&result.err().unwrap()), expected);
            assert_eq!(source.query_count(), FILE_READ as u32 + 1);
        } else {
            let frame = result.unwrap();
            assert_eq!(coverage(&frame).state, SourceState::Unavailable);
            assert!(frame.batches.is_empty());
            assert!(source.verify().await.unwrap());
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn changed_database_recovery_member_process_role_or_final_clock_refuses_completion() {
    for (ordinal, change) in [
        (FINAL_AUTHORITY, ("database_guid", Val::Text("recreated".into()))),
        (FINAL_AUTHORITY, ("recovery_fork_guid", Val::Text("recovered".into()))),
        (FINAL_AUTHORITY, ("database_file_guid", Val::Text("replaced".into()))),
        (FINAL_AUTHORITY, ("selected_database_id", Val::Int(8))),
        (FINAL_AUTHORITY, ("updateability", Val::Text("READ_ONLY".into()))),
        (FINAL_AUTHORITY, ("updateability", Val::Null)),
        (FINAL_AUTHORITY, ("observed_at", Val::Text("2020-01-01T06:01:00Z".into()))),
        (FINAL_PLATFORM, ("server_name", Val::Text("foreign\\NATIVE".into()))),
        (FINAL_PLATFORM, ("process_id", Val::Int(43))),
        (FINAL_EPOCH, ("started_at_ticks", Val::Int(101))),
    ] {
        let mut rows = replies(3, true);
        let current = rows[ordinal].as_ref().unwrap()[0].clone();
        rows[ordinal] = Ok(vec![replace(&current, &[change])]);
        let mut source = file_source(rows, &budget());
        let frame = source.observe().await.unwrap();
        assert_eq!(record_count(&frame), 3, "refusal must not erase the original collected facts");
        match source.verify().await {
            Ok(confirmed) => assert!(!confirmed),
            Err(error) => assert!(matches!(
                CollectionStop::from_error(&error),
                CollectionStop::SourceChanged | CollectionStop::InvalidPage
            )),
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn native_permission_gap_and_null_quantities_do_not_become_complete_zero_capacity() {
    let mut rows = replies(3, true);
    rows[FILE_READ] = Err(refusal(ErrorCode::PermissionDenied, 300));
    let mut source = file_source(rows, &budget());
    let frame = source.observe().await.unwrap();
    assert_eq!(
        (coverage(&frame).state, coverage(&frame).error_code),
        (SourceState::Unavailable, Some(ErrorCode::PermissionDenied))
    );
    assert!(frame.batches.is_empty());
    assert!(source.verify().await.unwrap(), "held permission gap is not transport loss");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut rows = replies(3, true);
    let mut files = files("shop", 7);
    files[1] = replace(&files[1], &[("used_pages", Val::Null), ("database_is_snapshot", Val::Null)]);
    rows[FILE_READ] = Ok(files);
    let mut source = file_source(rows, &budget());
    let frame = source.observe().await.unwrap();
    let OperationalPopulation::Storage(actual_rows) = &frame.batches[0].population else { panic!() };
    let OperationalRows::Files { files, .. } = actual_rows.as_ref() else { panic!() };
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].kind, FileKind::Data);
    assert_eq!(files[0].size_basis, StorageFileSizeBasis::Unknown, "unknown snapshot basis stays unknown");
    assert_eq!(files[0].used_pages, None, "native FILEPROPERTY NULL stays unknown");
    assert_eq!(files[1].kind, FileKind::Log);
    assert_eq!(files[1].size_pages, Counter::new(32));
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn caller_row_and_query_limits_preserve_no_complete_census_claim() {
    let mut budget = budget();
    budget.max_snapshot_rows = 2;
    let mut source = file_source(replies(3, true), &budget);
    let frame = source.observe().await.unwrap();
    assert_eq!(coverage(&frame).state, SourceState::Unavailable);
    assert_eq!(coverage(&frame).stopped, Some(CollectionStop::RowLimit));
    assert!(frame.batches.is_empty());
    assert_eq!(source.trace.calls()[FILE_READ].limit, 3);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut budget = self::budget();
    budget.max_queries = READER_QUERIES;
    let mut source = file_source(replies(3, true), &budget);
    let frame = source.observe().await.unwrap();
    assert_eq!(record_count(&frame), 3);
    assert_eq!(CollectionStop::from_error(&source.verify().await.err().unwrap()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), READER_QUERIES - 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn native_failure_and_transport_change_stop_before_any_later_dispatch() {
    for (ordinal, stop, changed) in [
        (FILE_ADMISSION, CollectionStop::Cancelled, false),
        (FILE_READ, CollectionStop::CancellationUnconfirmed, false),
        (FILE_READ, CollectionStop::TimedOut, false),
        (FILE_READ, CollectionStop::QueryLimit, false),
        (FILE_READ, CollectionStop::SourceUnavailable, true),
    ] {
        let mut rows = replies(3, true);
        let original =
            if changed { Error::new(ErrorCode::PermissionDenied, "original failed file read") } else { stop.error() };
        rows[ordinal] = Err(ReadError::Source(original.clone()));
        let mut source = file_source(rows, &budget());
        if changed {
            source.trace.change_generation_at(ordinal as u32 + 1);
        }
        if stop == CollectionStop::CancellationUnconfirmed {
            source.trace.unconfirmed_shutdown();
        }
        let actual = source.observe().await.err().unwrap();
        assert_eq!((actual.code, actual.detail, actual.message), (original.code, original.detail, original.message));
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
        assert_eq!(source.trace.close_count(), 1);
    }
    let mut source = file_source(replies(3, true), &budget());
    source.trace.change_generation_at(FILE_READ as u32 + 1);
    assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), FILE_READ as u32 + 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cancellation_during_file_read_keeps_original_close_ownership() {
    let mut source = file_source(replies(3, true), &budget());
    source.trace.pause_on_query(FILE_READ + 1);
    let mut observation = Box::pin(source.observe());
    std::future::poll_fn(|context| match observation.as_mut().poll(context) {
        std::task::Poll::Pending => std::task::Poll::Ready(()),
        std::task::Poll::Ready(_) => panic!("fixture file read must remain pending until its caller retires"),
    })
    .await;
    drop(observation);
    assert_eq!(source.query_count(), FILE_READ as u32 + 1);
    assert!(source.verify().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.trace.close_count(), 1);
}

#[tokio::test]
async fn public_file_metadata_does_not_borrow_view_definition_or_foreign_engine_authority() {
    let mut rows = replies(3, true);
    rows[4] = Ok(vec![replace(&properties(3, 208), &[("metadata_visibility", Val::Int(0))])]);
    rows[CLOSING_CLOCK] = Ok(vec![super::super::tests::clock(false, UNTIL)]);
    // Sequences need the right that this login lacks, so nobody asks for them.
    rows.drain(FILE_READ + 1..=FILE_READ + 2);
    let mut source = file_source(rows, &budget());
    let frame = source.observe().await.unwrap();
    assert_eq!((coverage(&frame).state, coverage(&frame).complete_scope), (SourceState::Collected, true));
    assert_eq!(record_count(&frame), 3);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let foreign = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: EngineId::from_static("postgres"),
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("foreign-machine"),
            native: NativeIdentity::new("foreign-instance"),
        },
    };
    let result = operational(FakeRead::new(vec![]), &foreign, &budget());
    assert!(result.is_err(), "foreign-engine ownership is refused before any native dispatch");
}

#[test]
fn the_existing_caller_budget_still_pays_setup_before_file_acquisition() {
    let mut caller = native_budget(&CollectionSubject::Database, &budget());
    caller.max_queries = 10;
    let native = native_budget(&CollectionSubject::Database, &caller);
    assert_eq!(native, caller, "Operational keeps its existing caller ceilings");
    let reader = ReadSession::budget_after_setup(native).unwrap();
    assert_eq!(reader.max_queries, 9);
    let mut one = caller;
    one.max_queries = 1;
    assert_eq!(
        CollectionStop::from_error(&ReadSession::budget_after_setup(one).err().unwrap()),
        CollectionStop::QueryLimit
    );
}

#[tokio::test]
async fn retry_cancellation_retires_the_completed_operational_frame() {
    let mut script = replies(3, true);
    script.insert(FINAL_PLATFORM, Err(ReadError::Stopped(CollectionStop::Cancelled)));
    let mut source = file_source(script, &budget());
    source.observe().await.unwrap();
    let error = source.observe().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    let attempts = source.query_count();
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), attempts);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

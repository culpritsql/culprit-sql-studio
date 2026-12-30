//! Native-shaped replies exercise the production scope/pager. They are not native cost or grant qualification.
use super::{replay_fixture::*, *};
use crate::resources::test_support::refusal;
use crate::{
    read::ReadResult,
    resources::test_support::{FakeRead, replace},
    value::{Rec, Val},
};
use culprit_model::{
    ErrorCode, MeasurementScope,
    resources::{DataIoAccounting, ResourceLimitBasis},
};
use culprit_mssql_knowledge::{
    activity::reads::held::database_context::fixture::epoch_fields,
    resources::readable_history::MssqlReadableResourceLimitation,
};
use culprit_protocol::SourcePartition;

fn scripted_reader(replies: Vec<ReadResult<Vec<Rec>>>) -> fixtures::Reader {
    configured(replies, CollectionBudget::default(), |io| io)
}

fn configured(
    replies: Vec<ReadResult<Vec<Rec>>>,
    budget: CollectionBudget,
    configure: impl FnOnce(FakeRead) -> FakeRead,
) -> fixtures::Reader {
    fixtures::database(configure(FakeRead::new(replies).with_generation(1)), budget)
}

async fn page(source: &mut fixtures::Reader) -> Result<Vec<ResourceHistorySample>> {
    let ResourceHistoryPage::Page { records, next_cursor } =
        source.read_page(TelemetryStream::ResourceSamples, None).await?
    else {
        return Err(invalid_data());
    };
    assert!(next_cursor.is_none());
    Ok(records)
}

#[tokio::test]
async fn each_native_readonly_role_retains_history_without_rebinding_its_samples_to_the_current_member() {
    // 0 is a primary whose database somebody set to read-only.
    for role in [0, 1, 2, 3] {
        let mut source = scripted_reader(replies(role));
        let header = source.observe().await.unwrap();
        let ResourceHistoryInventory::Readable(history) = &header.inventory else {
            panic!("expected readable resource history")
        };
        assert!(history.is_valid() && history.current_reader.has_qualified_local_owner());
        assert!(history.limitations().contains(&MssqlReadableResourceLimitation::HistoricalMemberUnknown));
        let rows = page(&mut source).await.unwrap();
        for row in rows {
            let ResourceHistorySample::Database(sample) = &row else { panic!("expected database resource sample") };
            assert!(row.is_valid());
            assert_eq!(sample.replica_role, Some(MssqlResourceReplicaRole::from_native_code(role).unwrap()));
            assert_eq!(sample.data_io_accounting, DataIoAccounting::ComputeLocalSsd);
            let metrics = sample.metrics();
            let cpu = metrics
                .iter()
                .find(|metric| metric.key == "cpu" && metric.scope == MeasurementScope::Database)
                .unwrap();
            assert_eq!(cpu.value, Some(0.0));
            assert_eq!(cpu.limit_basis, ResourceLimitBasis::DatabaseLimit);
        }
        assert!(source.recheck().await.unwrap());
        assert_eq!(source.query_count(), 9);
        assert_eq!(
            source.read.session().calls.iter().filter(|call| call.sql.contains("sys.dm_db_resource_stats")).count(),
            3
        );
        assert!(
            !source
                .read
                .session()
                .calls
                .iter()
                .any(|call| call.sql.contains("sys.resource_stats")
                    || call.sql.contains("sys.query_store_runtime_stats"))
        );
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.read.session().closed, 1);
    }
}

#[tokio::test]
async fn non_hyperscale_readers_keep_current_member_unknown_and_never_turn_pid_or_role_into_replica_identity() {
    let mut data = replies(1);
    for index in [2, 4, 6, 7] {
        data[index].as_mut().unwrap()[0] = replace(&data[index].as_ref().unwrap()[0], &[("replica_id", Val::Null)]);
    }
    for row in data[5].as_mut().unwrap() {
        *row = replace(row, &[("database_edition", Val::Text("Business Critical".into())), ("replica_id", Val::Null)]);
    }
    let mut source = scripted_reader(data);
    let header = source.observe().await.unwrap();
    let ResourceHistoryInventory::Readable(history) = &header.inventory else {
        panic!("expected readable resource history")
    };
    assert!(history.limitations().contains(&MssqlReadableResourceLimitation::CurrentMemberUnknown));
    assert!(matches!(
        history.current_reader.partition,
        SourcePartition::InstanceLocal { member: None, epoch: Some(_) }
    ));
    let rows = page(&mut source).await.unwrap();
    assert!(rows.iter().all(|row| matches!(
        row,
        ResourceHistorySample::Database(sample) if sample.data_io_accounting == DataIoAccounting::DataFiles
    )));
    assert!(source.recheck().await.unwrap());
    let _ = source.close().await;
}

/// The history doesn't say which copy it is from. So it costs nothing that a pool hides when this one was started.
#[tokio::test]
async fn a_readonly_copy_that_hides_its_start_still_answers_and_one_without_a_name_says_what_is_missing() {
    let without = |fields: &[(&'static str, Val)]| {
        let mut data = replies(1);
        for index in [2, 4, 6, 7] {
            data[index].as_mut().unwrap()[0] = replace(&data[index].as_ref().unwrap()[0], fields);
        }
        data
    };
    let mut source = scripted_reader(without(&epoch_fields(false)));
    let ResourceHistoryInventory::Readable(history) = source.observe().await.unwrap().inventory else {
        panic!("expected readable resource history")
    };
    assert!(matches!(
        history.current_reader.partition,
        SourcePartition::InstanceLocal { member: Some(_), epoch: None }
    ));
    assert_eq!(page(&mut source).await.unwrap().len(), 2);
    assert!(source.recheck().await.unwrap());

    let nameless: Vec<_> = epoch_fields(false).into_iter().chain([("replica_id", Val::Null)]).collect();
    let refused = scripted_reader(without(&nameless)).observe().await.err().expect("it could be any copy");
    assert!(refused.message.contains("ReplicaID"), "{refused:?}");
}

#[tokio::test]
async fn initial_and_paired_native_role_process_member_and_database_changes_refuse_the_same_held_read() {
    for index in [2, 4, 6, 7] {
        for (name, value) in [
            ("physical_incarnation", Val::Text("33333333-3333-3333-3333-333333333333".into())),
            ("incarnation", Val::Text("44444444-4444-4444-4444-444444444444".into())),
            ("replica_id", Val::Text("55555555-5555-5555-5555-555555555555".into())),
            ("local_process_id", Val::Int(99)),
            ("local_started_ticks", Val::Int(101)),
            ("selected_database_id", Val::Int(8)),
            ("updateability", Val::Text("READ_WRITE".into())),
        ] {
            // Initial process/member observations establish the original, so those changes are meaningful on subsequent guards.
            if index == 2 && !matches!(name, "physical_incarnation" | "incarnation" | "updateability") {
                continue;
            }
            let mut data = replies(1);
            data[index].as_mut().unwrap()[0] = replace(&data[index].as_ref().unwrap()[0], &[(name, value)]);
            let mut source = scripted_reader(data);
            if index == 2 {
                assert!(source.observe().await.is_err());
            } else {
                source.observe().await.unwrap();
                if index == 7 {
                    page(&mut source).await.unwrap();
                    assert!(source.recheck().await.is_err());
                } else {
                    assert!(page(&mut source).await.is_err());
                }
            }
            let _ = source.close().await;
        }
    }
}

#[tokio::test]
async fn a_nameless_copy_without_a_start_an_unknown_role_or_a_foreign_page_profile_gains_no_history_authority() {
    for changes in [
        vec![
            ("local_epoch_visible", Val::Bool(false)),
            ("local_started_ticks", Val::Null),
            ("local_now_ticks", Val::Null),
            ("local_started_without_offset", Val::Null),
            ("replica_id", Val::Null),
        ],
        vec![("updateability", Val::Null)],
    ] {
        let mut data = replies(1);
        data[2].as_mut().unwrap()[0] = replace(&data[2].as_ref().unwrap()[0], &changes);
        let mut source = scripted_reader(data);
        assert!(source.observe().await.is_err());
        assert_eq!(source.query_count(), 3);
        let _ = source.close().await;
    }
    // A primary's samples are well-formed. They're only refused because the inventory named another role.
    for (field, value, asked) in [
        ("replica_id", Val::Text("66666666-6666-6666-6666-666666666666".into()), 6),
        ("replica_role", Val::Null, 6),
        ("replica_role", Val::Int(0), 7),
        ("engine_edition", Val::Int(8), 6),
    ] {
        let mut data = replies(1);
        for row in data[5].as_mut().unwrap() {
            *row = replace(row, &[(field, value.clone())]);
        }
        let mut source = scripted_reader(data);
        source.observe().await.unwrap();
        assert!(page(&mut source).await.is_err());
        assert_eq!(source.query_count(), asked);
        let _ = source.close().await;
    }
}

#[tokio::test]
async fn role_changes_in_inventory_page_or_final_selection_and_transport_changes_never_publish_a_complete_read() {
    for index in [3, 5, 8] {
        let mut data = replies(1);
        for row in data[index].as_mut().unwrap() {
            *row = replace(row, &[("replica_role", Val::Int(if index == 3 { 0 } else { 2 }))]);
        }
        let mut source = scripted_reader(data);
        source.observe().await.unwrap();
        if index == 8 {
            page(&mut source).await.unwrap();
            assert!(!source.recheck().await.unwrap());
        } else {
            assert!(page(&mut source).await.is_err());
        }
        let _ = source.close().await;
    }
    let mut source = configured(replies(1), CollectionBudget::default(), |io| io.change_generation_at(4));
    source.observe().await.unwrap();
    assert!(page(&mut source).await.is_err());
    assert_eq!(source.query_count(), 4);
    let _ = source.close().await;
}

#[tokio::test]
async fn empty_partial_and_missing_suffix_history_are_distinct_from_a_healthy_empty_or_completed_window() {
    let empty = replace(
        &inventory(1),
        &[
            ("available_from", Val::Null),
            ("available_until", Val::Null),
            ("selected_count", Val::Int(0)),
            ("retained_count", Val::Int(0)),
            ("selected_first", Val::Null),
            ("selected_last", Val::Null),
            ("replica_role", Val::Null),
        ],
    );
    let partial = replace(&inventory(1), &[("available_from", Val::Text("2020-01-01T06:00:15Z".into()))]);
    for (inventory, stop) in [(empty, CollectionStop::SourceNotReady), (partial, CollectionStop::RetentionGap)] {
        let mut data = replies(1);
        data[3] = Ok(vec![inventory]);
        let mut source = scripted_reader(data);
        let header = source.observe().await.unwrap();
        let ResourceHistoryInventory::Readable(history) = &header.inventory else {
            panic!("expected readable resource history")
        };
        assert!(!history.history.covers_request());
        assert!(matches!(
            source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap(),
            ResourceHistoryPage::Stopped(actual) if actual == stop
        ));
        assert_eq!(source.query_count(), 4);
        let _ = source.close().await;
    }
    let mut data = replies(1);
    data[5] = Ok(vec![]);
    let mut source = scripted_reader(data);
    source.observe().await.unwrap();
    assert!(page(&mut source).await.unwrap().is_empty());
    assert!(!source.recheck().await.unwrap());
    let _ = source.close().await;
}

#[tokio::test]
async fn native_failures_cancellation_and_tighter_query_caps_stop_without_a_post_error_guard_or_reopen() {
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::TimedOut,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::ByteLimit,
    ] {
        let mut data = replies(1);
        data[5] = Err(ReadError::Stopped(stop));
        let mut source = scripted_reader(data);
        source.observe().await.unwrap();
        assert!(matches!(
            source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap(),
            ResourceHistoryPage::Stopped(actual) if actual == stop
        ));
        assert_eq!(source.query_count(), 6);
        let _ = source.close().await;
        assert_eq!(source.read.session().closed, 1);
    }
    let mut data = replies(1);
    data[5] = Err(refusal(ErrorCode::PermissionDenied, 300));
    let mut source = configured(data, CollectionBudget::default(), |io| io.change_generation_at(6));
    source.observe().await.unwrap();
    assert_eq!(page(&mut source).await.err().unwrap().code, ErrorCode::PermissionDenied);
    assert_eq!(source.query_count(), 6);
    let _ = source.close().await;
    let mut source = configured(replies(1), CollectionBudget::default(), |io| io.with_query_limit(8));
    source.observe().await.unwrap();
    page(&mut source).await.unwrap();
    assert_eq!(CollectionStop::from_error(&source.recheck().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 8);
    let _ = source.close().await;
    let mut source = configured(replies(1), CollectionBudget::default(), |io| {
        let mut io = io.pause_on_query(3);
        io.shutdown = SourceShutdown::Unconfirmed;
        io
    });
    assert!(tokio::time::timeout(std::time::Duration::from_millis(2), source.observe()).await.is_err());
    assert_eq!(source.query_count(), 3);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
}

#[tokio::test]
async fn paged_readable_history_keeps_native_lookahead_and_one_cursor_owner_across_both_pages() {
    let mut data = replies(1);
    data.splice(
        7..7,
        [
            Ok(vec![authority("2020-01-01T06:02:02Z")]),
            Ok(vec![sample("2020-01-01T06:00:30Z", 1)]),
            Ok(vec![authority("2020-01-01T06:02:03Z")]),
        ],
    );
    let budget = CollectionBudget { page_rows: 1, ..CollectionBudget::default() };
    let mut source = configured(data, budget, |io| io);
    source.observe().await.unwrap();
    let ResourceHistoryPage::Page { records: first, next_cursor: Some(cursor) } =
        source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap()
    else {
        panic!("expected first page")
    };
    assert_eq!(first.len(), 1);
    let ResourceHistoryPage::Page { records: last, next_cursor: None } =
        source.read_page(TelemetryStream::ResourceSamples, Some(&cursor)).await.unwrap()
    else {
        panic!("expected final page")
    };
    assert_eq!(last.len(), 1);
    assert_ne!(first[0].at(), last[0].at());
    assert!(source.recheck().await.unwrap());
    assert_eq!(source.query_count(), 12);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

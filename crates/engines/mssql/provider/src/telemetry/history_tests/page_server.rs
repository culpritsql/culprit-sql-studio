use super::*;
use crate::read::{ReadError, ReadResult};
use culprit_mssql_knowledge::query_store::page_server_reads::PageServerProperty;
use culprit_mssql_knowledge::query_store::reads::history::fixture::pressure;
use culprit_mssql_portable::reports::page_reads::PageServerReadAvailability;

fn description(availability: i64) -> Vec<ReadResult<Vec<Rec>>> {
    let mut replies = description_rows();
    let Ok(options) = &mut replies[3] else { unreachable!() };
    options[0] = replace(&options[0], &[("page_server_read_availability", Val::Int(availability))]);
    replies
}

fn runtime(availability: i64) -> Rec {
    let mut changes = vec![("page_server_read_availability", Val::Int(availability))];
    if availability == 1 {
        changes.extend([
            ("avg_page_server_io_reads", Val::Float(12.5)),
            ("last_page_server_io_reads", Val::Int(9_007_199_254_740_993)),
            ("min_page_server_io_reads", Val::Int(0)),
            ("max_page_server_io_reads", Val::Int(i64::MAX)),
            ("stdev_page_server_io_reads", Val::Float(1.25)),
        ]);
    }
    replace(&identified_runtime(1, 3_000), &changes)
}

#[tokio::test]
async fn same_native_page_retains_all_statistics_and_distinct_original_availability_without_more_queries() {
    for (code, availability) in [
        (0, PageServerReadAvailability::NotApplicable),
        (1, PageServerReadAvailability::Available),
        (2, PageServerReadAvailability::Unknown),
        (3, PageServerReadAvailability::Unavailable),
    ] {
        let mut replies = description(code);
        replies[6] = Ok(vec![Rec::of(&[("plan_id", Val::Int(4))])]);
        replies.extend([Ok(vec![pressure()]), Ok(vec![runtime(code)])]);
        let mut reader =
            history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433)
                .unwrap();
        let original = reader.observe().await.unwrap();
        assert_eq!(
            original.settings.native_properties()[PageServerReadAvailability::PROPERTY],
            availability.native_property()
        );
        let HistoryPage::Page { records, next_cursor: None } =
            reader.read_page(TelemetryStream::QueryRuntime, None).await.unwrap()
        else {
            panic!("one native runtime page")
        };
        let HistoryRow::Fragment { measurement: QueryStoreFragment::QueryRuntime(point), .. } = &records[0] else {
            panic!("runtime")
        };
        let statistics = point.page_server_reads.as_ref().unwrap();
        assert_eq!(statistics.availability, availability);
        if code == 1 {
            assert_eq!(statistics.last_pages.as_deref(), Some("9007199254740993"));
            assert_eq!(statistics.minimum_pages.as_deref(), Some("0"));
            assert_eq!(statistics.standard_deviation_pages, Some(1.25));
        } else {
            assert!(!statistics.has_values());
        }
        assert_eq!(point.key.native.qualifiers["replica_group_id"], "1");
        assert_eq!(point.key.native.qualifiers["execution_type"], "3");
        assert_eq!(reader.query_count(), 9, "metadata/pressure/page reads are unchanged");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn profile_change_during_page_read_is_source_changed() {
    let mut replies = description(1);
    replies[6] = Ok(vec![Rec::of(&[("plan_id", Val::Int(4))])]);
    replies.extend([Ok(vec![pressure()]), Ok(vec![runtime(2)])]);
    let mut reader =
        history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433).unwrap();
    reader.observe().await.unwrap();
    assert!(matches!(
        reader.read_page(TelemetryStream::QueryRuntime, None).await.unwrap(),
        HistoryPage::Stopped(CollectionStop::SourceChanged)
    ));
    assert_eq!(reader.query_count(), 9);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn original_capability_is_rechecked_even_for_empty_native_rows_without_claiming_healthy_zero() {
    let mut replies = description(1);
    replies.extend([
        Ok(vec![pressure()]),
        Ok(vec![]),
        Ok(vec![pressure()]),
        Ok(vec![]),
        Ok(vec![pressure()]),
        Ok(vec![pressure()]),
        Ok(vec![pressure()]),
    ]);
    replies.extend(closing_rows(3));
    let mut reader =
        history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433).unwrap();
    let initial = reader.observe().await.unwrap();
    assert_eq!(initial.settings.layout.page_server_reads, PageServerReadAvailability::Available);
    for stream in [
        TelemetryStream::QueryRuntime,
        TelemetryStream::QueryWaits,
        TelemetryStream::QueryDefinitions,
        TelemetryStream::PlanDefinitions,
    ] {
        assert!(matches!(
            reader.read_page(stream, None).await.unwrap(),
            HistoryPage::Page { records, next_cursor: None } if records.is_empty()
        ));
    }
    let recheck = reader.recheck().await.unwrap();
    assert_eq!(recheck.metadata.settings.layout.page_server_reads, PageServerReadAvailability::Unavailable);
    assert_eq!(reader.query_count(), 19, "the existing final description owns this check");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn stopped_runtime_projection_never_falls_back_or_loses_unconfirmed_shutdown() {
    for stop in [
        CollectionStop::QueryLimit,
        CollectionStop::ByteLimit,
        CollectionStop::TimedOut,
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
    ] {
        let mut replies = description(1);
        replies.extend([Ok(vec![pressure()]), Err(ReadError::Stopped(stop))]);
        let mut io = FakeRead::new(replies);
        if stop == CollectionStop::CancellationUnconfirmed {
            io.shutdown = SourceShutdown::Unconfirmed;
        }
        let mut reader = history_reader(io, CollectionBudget::default(), "fixture.invalid".into(), 1433).unwrap();
        reader.observe().await.unwrap();
        let error = reader.read_page(TelemetryStream::QueryRuntime, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(
            reader.close().await,
            if stop == CollectionStop::CancellationUnconfirmed {
                SourceShutdown::Unconfirmed
            } else {
                SourceShutdown::Quiescent
            }
        );
    }
}

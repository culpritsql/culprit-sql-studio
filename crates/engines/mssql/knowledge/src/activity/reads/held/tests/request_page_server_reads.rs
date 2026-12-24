use crate::activity::reads::IdentityDetail;
use crate::activity::reads::held::fixture::{authority, metadata, reader};
use crate::activity::reads::held::page_server_reads::Availability;
use crate::activity::reads::held::{ActivityReader, ReadOptions, page_server_reads};
use crate::row::{NativeRow, Val};
use crate::session::ReadError;
use crate::session::scripted::refusal;
use crate::sql_parameter::SqlParameter;
use culprit_model::ErrorCode;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};

fn page_fields(row: &NativeRow, capability: i64, value: Val) -> NativeRow {
    let mut fields = row
        .columns()
        .filter(|(name, _)| {
            !matches!(
                *name,
                "request_page_server_read_capability"
                    | "request_page_server_read_availability"
                    | "request_page_server_reads"
            )
        })
        .map(|(name, value)| (name, value.clone()))
        .collect::<Vec<_>>();
    fields.extend([
        ("request_page_server_read_capability", Val::Int(capability)),
        ("request_page_server_read_availability", Val::Int(capability)),
        ("request_page_server_reads", value),
    ]);
    NativeRow::of(&fields)
}

#[test]
fn optional_native_layout_and_counters_keep_missing_null_zero_and_exact_bigint_distinct() {
    assert_eq!(page_server_reads::capability(&NativeRow::of(&[])).unwrap(), Availability::Unknown);
    assert_eq!(page_server_reads::count(&NativeRow::of(&[])).unwrap(), None);
    for (value, expected) in [
        (Val::Null, None),
        (Val::Int(0), Some(0)),
        (Val::Int(9007199254740993), Some(9007199254740993)),
        (Val::Int(i64::MAX), Some(i64::MAX as u64)),
    ] {
        assert_eq!(
            page_server_reads::count(&page_fields(&NativeRow::of(&[]), 1, value))
                .unwrap()
                .map(culprit_model::Counter::get),
            expected
        );
    }
    for unavailable in [0, 2, 3] {
        assert_eq!(page_server_reads::count(&page_fields(&NativeRow::of(&[]), unavailable, Val::Null)).unwrap(), None);
        assert!(page_server_reads::count(&page_fields(&NativeRow::of(&[]), unavailable, Val::Int(0))).is_err());
    }
    for malformed in [Val::Int(-1), Val::Text("9223372036854775808".into()), Val::Float(1.0)] {
        assert!(page_server_reads::count(&page_fields(&NativeRow::of(&[]), 1, malformed)).is_err());
    }
    let bad = page_fields(&NativeRow::of(&[]), 4, Val::Null);
    assert!(page_server_reads::capability(&bad).is_err());
}

#[tokio::test]
async fn same_held_profile_exposes_request_count_once_without_borrowing_session_totals_or_extra_dispatch() {
    for pages in [0, 9007199254740993, i64::MAX] {
        let raw = page_fields(&metadata(42), 1, Val::Int(pages));
        let before = page_fields(&authority(&raw), 1, Val::Null);
        let mut source =
            reader(vec![Ok(vec![before.clone()]), Ok(vec![raw]), Ok(vec![before])], IdentityDetail::AzureDatabase);
        let frame = crate::activity::reads::held::census::capture(&mut source, None).await.unwrap();
        let records = &frame.rows;
        assert_eq!(
            records[0].request_counters.as_ref().unwrap().page_server_reads,
            culprit_model::Counter::from_i64(pages)
        );
        assert!(records[0].session_counters.page_server_reads.is_none());
        assert_eq!(source.query_count(), 3);
        assert!(source.session().calls[1].sql.contains("r.page_server_reads"));
        assert!(matches!(
            &source.session().calls[1].parameters[..],
            [SqlParameter::Integer(501), SqlParameter::Integer(1)]
        ));
        assert!(source.session().calls.iter().all(|call| call.sql.contains("/* culprit */")));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.session().closed, 1);
    }
}

#[tokio::test]
async fn unknown_unavailable_or_denied_metadata_never_promotes_a_later_capability_or_healthy_zero() {
    for capability in [0, 2, 3] {
        let raw = page_fields(&metadata(42), capability, Val::Null);
        let before = page_fields(&authority(&raw), capability, Val::Null);
        let mut source =
            reader(vec![Ok(vec![before.clone()]), Ok(vec![raw]), Ok(vec![before])], IdentityDetail::AzureDatabase);
        let frame = crate::activity::reads::held::census::capture(&mut source, None).await.unwrap();
        let records = &frame.rows;
        assert_eq!(records[0].request_counters.as_ref().unwrap().page_server_reads, None);
        assert_eq!(records[0].request_counters.as_ref().unwrap().cpu_ms, Some(culprit_model::Counter::new(10)));
        assert!(!source.session().calls[1].sql.contains("r.page_server_reads"));
        assert_eq!(source.query_count(), 3);
    }
    let denied = || Err(refusal(ErrorCode::PermissionDenied, 300));
    let mut source = reader(vec![denied(), Ok(vec![metadata(42)]), denied()], IdentityDetail::AzureDatabase);
    let frame = crate::activity::reads::held::census::capture(&mut source, None).await.unwrap();
    assert!(!frame.snapshot.coverage.complete_scope);
    assert!(frame.rows[0].request_counters.as_ref().unwrap().page_server_reads.is_none());
    assert_eq!(source.query_count(), 3);
}

#[tokio::test]
async fn a_changed_final_native_profile_refuses_the_original_positive_request_counter() {
    let raw = page_fields(&metadata(42), 1, Val::Int(9007199254740993));
    for final_capability in [0, 2, 3] {
        let initial = page_fields(&authority(&raw), 1, Val::Null);
        let final_row = page_fields(&authority(&raw), final_capability, Val::Null);
        let mut source =
            reader(vec![Ok(vec![initial]), Ok(vec![raw.clone()]), Ok(vec![final_row])], IdentityDetail::AzureDatabase);
        let error = crate::activity::reads::held::census::capture(&mut source, None).await.err().unwrap();
        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::SourceChanged)));
        assert_eq!(source.query_count(), 3);
    }
}

#[tokio::test]
async fn final_optional_authority_denial_withholds_only_the_unattested_optional_count_and_keeps_the_frame_gap() {
    let raw = page_fields(&metadata(42), 1, Val::Int(9007199254740993));
    let initial = page_fields(&authority(&raw), 1, Val::Null);
    let mut source = reader(
        vec![Ok(vec![initial]), Ok(vec![raw]), Err(refusal(ErrorCode::PermissionDenied, 300))],
        IdentityDetail::AzureDatabase,
    );
    let frame = crate::activity::reads::held::census::capture(&mut source, None).await.unwrap();
    let records = &frame.rows;
    assert_eq!(records.len(), 1);
    let counters = records[0].request_counters.as_ref().unwrap();
    assert!(counters.page_server_reads.is_none());
    assert_eq!(counters.cpu_ms, Some(culprit_model::Counter::new(10)));
    let coverage = &frame.snapshot.coverage;
    assert!(!coverage.complete_scope);
    assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(source.query_count(), 3);
}

#[tokio::test]
async fn context_free_metadata_can_observe_capability_without_rereading_or_inventing_a_counter() {
    let raw = page_fields(&metadata(42), 1, Val::Null);
    let mut source = reader(vec![Ok(vec![raw])], IdentityDetail::Endpoint);
    let frame = source
        .observe_baseline()
        .await
        .and_then(crate::activity::reads::held::ActivityBaseline::into_complete)
        .unwrap();
    assert_eq!(frame.context.request_page_server_read_capability, Availability::Available);
    assert_eq!(frame.records[0].facts.request_counters.as_ref().unwrap().page_server_reads, None);
    assert_eq!(source.query_count(), 1);
    assert!(!source.session().calls[0].sql.contains("r.page_server_reads"));
}

#[tokio::test]
async fn terminal_final_authority_stops_never_publish_a_first_point_count_or_retry() {
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::TimedOut,
        CollectionStop::QueryLimit,
        CollectionStop::CancellationUnconfirmed,
    ] {
        let raw = page_fields(&metadata(42), 1, Val::Int(9007199254740993));
        let initial = page_fields(&authority(&raw), 1, Val::Null);
        let mut source = reader(
            vec![Ok(vec![initial]), Ok(vec![raw]), Err(ReadError::Stopped(stop))],
            IdentityDetail::AzureDatabase,
        );
        let error = crate::activity::reads::held::census::capture(&mut source, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(source.query_count(), 3);
        assert_eq!(source.session().closed, 0, "the capture caller retains the native shutdown owner");
        source.fixture_session_mut().shutdown = SourceShutdown::Unconfirmed;
        assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
        assert_eq!(source.session().closed, 1);
    }
}

#[tokio::test]
async fn a_stricter_caller_query_budget_cannot_skip_the_final_profile_check_or_retry() {
    let raw = page_fields(&metadata(42), 1, Val::Int(9007199254740993));
    let initial = page_fields(&authority(&raw), 1, Val::Null);
    let mut source = ActivityReader::new(
        crate::session::scripted::FakeRead::new(vec![Ok(vec![initial]), Ok(vec![raw])]).with_query_limit(2),
        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::AzureDatabase },
        "fixture.invalid".into(),
        1433,
    );
    let error = crate::activity::reads::held::census::capture(&mut source, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 2, "the rejected final check performs no native dispatch");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.session().closed, 1);
}

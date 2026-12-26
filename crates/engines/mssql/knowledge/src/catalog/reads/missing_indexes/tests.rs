use super::{fixture::row, *};
use crate::{
    row::{NativeRow as Rec, Val, replace},
    session::scripted::FakeRead,
};
use culprit_model::Counter;
use culprit_model::{ErrorCode, ResetMarker};

fn link(group: i64, hash: &str) -> Rec {
    Rec::of(&[("group_handle", Val::Int(group)), ("query_hash", Val::Text(hash.into()))])
}
#[test]
fn native_identifier_lists_use_the_shared_lexer_and_reject_partial_or_ambiguous_input() {
    assert_eq!(
        bracket_list(Some("[tenant]]id], [owner, name], [a.b]".into())).unwrap(),
        vec!["tenant]id", "owner, name", "a.b"]
    );
    assert_eq!(bracket_list(None).unwrap(), Vec::<String>::new());
    for raw in ["", "[broken", "[a],", "[a] trailing", "[]", "[a] [b]", "'not an identifier'"] {
        assert!(bracket_list(Some(raw.into())).is_err(), "{raw}");
    }
}
#[tokio::test]
async fn no_recommendations_require_no_query_association_read() {
    let mut reader = FakeRead::new(vec![Ok(Vec::new())]);
    let read = application(&mut reader).await.unwrap();
    assert!(read.indexes.is_empty() && read.query_link_failure.is_none());
    assert_eq!(reader.calls.len(), 1);
}
/// The server is asked for one request more than fits, so an answer that was cut short is never taken for all of them.
#[tokio::test]
async fn one_request_over_the_limit_refuses_the_list() {
    let mut reader = FakeRead::new(vec![Ok(vec![row(), replace(&row(), &[("group_handle", Val::Int(9))])])]);
    let error = read(&mut reader, 1).await.err().unwrap();
    assert_eq!(error.detail, CollectionStop::RowLimit.error().detail);
    assert!(matches!(reader.calls[0].parameters.as_slice(), [SqlParameter::Integer(2)]));
}
#[tokio::test]
async fn native_links_are_database_scoped_deduplicated_and_attached_to_known_groups() {
    let hash = "0x0123456789ABCDEF";
    let mut reader =
        FakeRead::new(vec![Ok(vec![row()]), Ok(vec![link(7, hash), link(7, hash), link(8, "0x0000000000000001")])]);
    let read = application(&mut reader).await.unwrap();
    assert_eq!(read.indexes[0].equality, vec!["tenant]id", "owner, name"]);
    assert_eq!(read.indexes[0].query_hashes, vec![hash]);
    assert!(read.query_link_failure.is_none());
    assert!(reader.calls[1].sql.contains("WHERE mid.database_id=DB_ID()"));
    assert!(reader.calls[1].sql.contains("JOIN sys.dm_db_missing_index_groups"));
}
#[tokio::test]
async fn optional_association_failures_are_explicit_and_uncertain_native_work_fails_the_read() {
    let denied = Error::new(ErrorCode::PermissionDenied, "fixture");
    let mut reader = FakeRead::new(vec![Ok(vec![row()]), Err(ReadError::Source(denied))]);
    let read = application(&mut reader).await.unwrap();
    assert_eq!(read.indexes.len(), 1);
    assert_eq!(read.query_link_failure.unwrap().code, ErrorCode::PermissionDenied);
    let failures = [CollectionStop::CancellationUnconfirmed, CollectionStop::TimedOut, CollectionStop::QueryLimit]
        .into_iter()
        .map(CollectionStop::error)
        .chain(
            [ErrorCode::AuthFailed, ErrorCode::ConnectionFailed]
                .into_iter()
                .map(|code| Error::new(code, "fixture native failure")),
        );
    for failure in failures {
        let mut reader = FakeRead::new(vec![Ok(vec![row()]), Err(failure.clone().into())]);
        let error = application(&mut reader).await.err().unwrap();
        assert_eq!(error.code, failure.code);
        assert_eq!(error.detail, failure.detail);
        assert_eq!(reader.calls.len(), 2);
    }
}
#[tokio::test]
async fn raw_advice_keeps_native_identity_exact_counters_and_unknown_associations() {
    let row = replace(&row(), &[("user_seeks", Val::Int(9_007_199_254_740_993))]);
    let mut reader = FakeRead::new(vec![Ok(vec![row.clone()]), Ok(Vec::new())]);
    let read = read(&mut reader, 10).await.unwrap();
    let sample = &read.indexes[0];
    assert_eq!(sample.seeks, Counter::new(9_007_199_254_740_993));
    assert_eq!(sample.index_handle, 8);
    assert_eq!(sample.query_hashes, Some(Vec::new()));
    assert_eq!(sample.reset, ResetMarker::Unknown);
    assert!(sample.is_valid());
    let denied = Error::new(ErrorCode::PermissionDenied, "fixture");
    let mut reader = FakeRead::new(vec![Ok(vec![row]), Err(ReadError::Source(denied))]);
    let read = super::read(&mut reader, 10).await.unwrap();
    assert!(read.indexes[0].query_hashes.is_none());
    assert!(read.query_link_failure.is_some());
}

#[tokio::test]
async fn malformed_native_rows_stop_before_any_optional_query() {
    for change in [("user_seeks", Val::Null), ("equality_columns", Val::Text("[broken".into()))] {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&row(), &[change])])]);
        assert!(application(&mut reader).await.is_err());
        assert_eq!(reader.calls.len(), 1);
    }
}
/// Without its cost, a recommendation can't be ranked.
#[tokio::test]
async fn a_recommendation_whose_cost_can_not_be_right_is_left_out_and_counted() {
    let costly = replace(&row(), &[("avg_total_user_cost", Val::Float(f64::NAN))]);
    let read = application(&mut FakeRead::new(vec![Ok(vec![costly, row()]), Ok(Vec::new())])).await.unwrap();
    assert_eq!(read.indexes.len(), 1);
    let [gap] = read.unread_counts.as_slice() else { panic!("{:?}", read.unread_counts) };
    assert_eq!((gap.column.as_str(), gap.rows, gap.rows_left_out), ("avg_total_user_cost", 1, true));
}

use super::{fixture::row, *};
use crate::{
    reads::{DeclaredRead, Point},
    row::{NativeRow as Rec, Val, replace},
    session::scripted::FakeRead,
    test_support::{
        played::{Says, Session, opening_of, take},
        recorded::Recorded,
    },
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
}
/// The views have no keys, so without the tables the server would hash, which takes query memory, or it would read a whole
/// view again for each row. This read also runs by itself while query memory is short.
#[test]
fn both_statements_join_the_suggestions_of_this_database_by_key() {
    for sql in templates() {
        let (own, counted) = sql.split_once("INSERT @groups").unwrap();
        assert_eq!(own.matches("PRIMARY KEY").count(), 2, "{sql}");
        assert!(own.contains("sys.dm_db_missing_index_details WHERE database_id=DB_ID()"), "{sql}");
        assert!(counted.contains("JOIN @suggested mid ON mid.index_handle=mig.index_handle"), "{sql}");
        assert!(counted.contains("JOIN @groups mig ON mig.group_handle"), "{sql}");
        assert_eq!(sql.matches("FORCE ORDER,LOOP JOIN,MAXDOP 1").count(), 2, "{sql}");
        // For more rows the server would sort what it inserts.
        assert_eq!(sql.matches("OPTIMIZE FOR(@every=1)").count(), sql.matches("INSERT @").count(), "{sql}");
    }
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
/// SQL Server 2017 suggests an index and can't say for which query.
#[tokio::test]
async fn a_server_that_does_not_know_the_queries_keeps_its_suggestions_and_says_so() {
    let nothing = Rec::of(&[("group_handle", Val::Null), ("query_hash", Val::Null)]);
    let mut reader = FakeRead::new(vec![Ok(vec![row()]), Ok(vec![nothing])]);
    let read = read(&mut reader, 10).await.unwrap();
    assert_eq!((read.indexes.len(), &read.indexes[0].query_hashes), (1, &None));
    assert_eq!(read.query_link_failure.unwrap().code, ErrorCode::Unsupported);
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

/// On an overloaded SQL Server 2025 one of its statements took 552 ms, and the read is approved all the same. That is right
/// only as long as nobody asks such a server for its suggestions.
#[tokio::test]
async fn a_server_without_room_is_never_asked_for_its_suggestions() {
    let read = DeclaredRead::MissingIndexes.recipe();
    let servers = Recorded::of_release(read, 17);
    assert!(!servers.is_empty());
    for server in &servers {
        let ask = async |says: Vec<Says>| {
            let mut io = Session { uses: read.uses.added(), ..Session::saying(server, says) };
            let opening = opening_of(MissingIndexes::RECIPE.limit, server);
            let ended = take(Point::<MissingIndexes>::default(), opening, &mut io).await.map(|_| ());
            let is_data = |sql: &str| sql.contains("sys.dm_db_missing_index");
            (ended, io.said, io.asked.sent.iter().filter(|sent| is_data(&sent.sql)).count())
        };
        let (ended, _, asked) = ask(vec![]).await;
        assert_eq!((ended.is_ok(), asked), (true, 2));
        // These two stopped it in every run on the overloaded server.
        for (load, value) in [("runnable_tasks", 2), ("process_physical_low", 1)] {
            let (ended, said, asked) = ask(vec![Says(0..usize::MAX, load, Val::Int(value))]).await;
            let stopped = ended.expect_err("a server without room");
            assert_eq!(CollectionStop::from_error(&stopped), CollectionStop::Pressure, "{load}");
            assert_eq!((said, asked), (true, 0), "{load}");
        }
    }
}

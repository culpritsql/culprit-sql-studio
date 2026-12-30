use super::*;
use crate::resources::test_support::refusal;
use culprit_mssql_knowledge::{
    reads::{PointRead, Proof},
    subject::DatabaseAuthority,
};

const FROM: &str = "2020-01-01T06:02:00Z";
const UNTIL: &str = "2020-01-01T06:02:01Z";
const FINAL: &str = "2020-01-01T06:02:02Z";

fn authority(edition: i64, writable: Option<bool>, at: &str) -> Rec {
    replace(
        &culprit_mssql_knowledge::query_store::reads::history::fixture::authority(edition),
        &[
            ("selected_database_id", Val::Int(5)),
            ("catalog_database_id", Val::Int(5)),
            ("major", Val::Int(if edition == 8 { 12 } else { 16 })),
            ("observed_at", Val::Text(at.into())),
            (
                "updateability",
                writable
                    .map(|value| Val::Text(if value { "READ_WRITE" } else { "READ_ONLY" }.into()))
                    .unwrap_or(Val::Null),
            ),
        ],
    )
}
fn native_owner(edition: i64, row: Rec) -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![replace(
            &culprit_mssql_knowledge::query_store::reads::history::fixture::native_platform(edition),
            &[("major", Val::Text(if edition == 8 { "12" } else { "16" }.into()))],
        )]),
        Ok(vec![crate::instance::test_support::epoch(100)]),
        Ok(vec![row]),
    ]
}
fn script(edition: i64, visible: bool, links: bool, empty: bool, after: Rec) -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    let mut replies = vec![Ok(vec![Rec::of(&[("edition", Val::Int(edition))])])];
    replies.extend(native_owner(edition, authority(edition, Some(true), FROM)));
    replies.push(Ok(vec![clock(visible, FROM)]));
    if visible {
        replies.push(Ok(vec![culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row()]));
        replies.push(Ok(if empty {
            vec![]
        } else {
            vec![culprit_mssql_knowledge::catalog::reads::missing_indexes::fixture::row()]
        }));
        if !empty {
            replies.push(if links { Ok(vec![]) } else { Err(refusal(ErrorCode::PermissionDenied, 300)) });
        }
    }
    replies.push(Ok(vec![clock(visible, UNTIL)]));
    replies.extend(native_owner(edition, after));
    replies
}
fn catalog_budget() -> CollectionBudget {
    crate::capture_budgets::bounded("mssql.missing-indexes", &CollectionBudget::default())
}
fn capture(native: FakeRead, budget: &CollectionBudget) -> Scripted<Point<MissingIndexes>> {
    scripted("mssql.missing-indexes", native, Point::default(), &CollectionSubject::Database, budget, None).unwrap()
}

#[tokio::test]
async fn native_missing_index_hints_use_the_existing_decoder_and_known_read_write_owner_with_full_budget() {
    for edition in [2, 3, 4, 8] {
        let native =
            FakeRead::new(script(edition, true, true, false, authority(edition, Some(true), FINAL))).with_generation(1);
        let mut source = capture(native, &catalog_budget());
        let frame = source.observe().await.unwrap();
        assert!(matches!(MissingIndexes::PROOF, Proof::Database(DatabaseAuthority::Catalog)));
        assert!(frame.target.database().unwrap().incarnation.is_none());
        let context = NativeReadContext {
            target: frame.target.clone(),
            partition: frame.partition.clone(),
            observed_from: frame.window.observed_from.as_str().to_owned(),
            observed_until: frame.window.observed_until.as_str().to_owned(),
            database_writable: Some(true),
        };
        assert!(context.has_qualified_local_owner());
        assert_eq!(frame.rows.len(), 1);
        let hint = &frame.rows[0];
        assert_eq!(hint.table.database_id, 5);
        assert_eq!(hint.equality, ["tenant]id", "owner, name"]);
        assert_eq!(hint.query_hashes, Some(vec![]));
        assert!(source.verify().await.unwrap());
        assert_eq!(source.query_count(), 12, "plus the real source SET1 fits the shared13 ceiling");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.trace.closed.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn native_catalog_hints_keep_empty_partial_and_invisible_metadata_distinct() {
    for (visible, links, empty, expected) in [
        (true, true, true, SourceState::Empty),
        (true, false, false, SourceState::Partial),
        (false, true, true, SourceState::Unavailable),
    ] {
        let native =
            FakeRead::new(script(8, visible, links, empty, authority(8, Some(true), FINAL))).with_generation(1);
        let mut source = capture(native, &catalog_budget());
        let frame = source.observe().await.unwrap();
        assert_eq!(frame.coverage.state, expected);
        assert_eq!(frame.coverage.complete_scope, expected == SourceState::Empty);
        assert_eq!(frame.rows.is_empty(), empty);
        assert!(source.verify().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_readable_member_names_the_indexes_that_its_own_queries_miss() {
    let mut replies = script(8, true, true, false, authority(8, Some(false), FINAL));
    replies[3] = Ok(vec![authority(8, Some(false), FROM)]);
    let mut source = capture(FakeRead::new(replies).with_generation(1), &catalog_budget());
    assert_eq!(source.observe().await.unwrap().rows.len(), 1);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn native_hints_refuse_an_unknown_role_and_foreign_rows_before_optional_association_work() {
    let mut replies = script(8, true, true, false, authority(8, Some(true), FINAL));
    replies[3] = Ok(vec![authority(8, None, FROM)]);
    let mut source = capture(FakeRead::new(replies).with_generation(1), &catalog_budget());
    assert!(source.observe().await.is_err());
    assert_eq!(source.query_count(), 4);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let mut replies = script(8, true, true, false, authority(8, Some(true), FINAL));
    replies[6] = Ok(vec![replace(
        &culprit_mssql_knowledge::catalog::reads::missing_indexes::fixture::row(),
        &[("database_id", Val::Int(6))],
    )]);
    let mut source = capture(FakeRead::new(replies).with_generation(1), &catalog_budget());
    assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 7, "no association SQL after contradictory native DB identity");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn catalog_hint_final_owner_caller_and_failed_shutdown_cannot_be_replaced_or_certified() {
    for case in ["fork", "role", "caller-12", "unconfirmed"] {
        let after = match case {
            "fork" => {
                replace(&authority(8, Some(true), FINAL), &[("recovery_fork_guid", Val::Text("another-fork".into()))])
            }
            "role" => authority(8, Some(false), FINAL),
            _ => authority(8, Some(true), FINAL),
        };
        let mut replies = script(8, true, true, false, after);
        if case == "unconfirmed" {
            replies[5] = Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        }
        let mut native = FakeRead::new(replies).with_generation(1);
        if case == "unconfirmed" {
            native.shutdown = SourceShutdown::Unconfirmed;
        }
        let mut budget = catalog_budget();
        if case == "caller-12" {
            budget.max_queries = 12;
        }
        let mut source = capture(native, &budget);
        if case == "unconfirmed" {
            assert_eq!(
                CollectionStop::from_error(&source.observe().await.err().unwrap()),
                CollectionStop::CancellationUnconfirmed
            );
        } else {
            source.observe().await.unwrap();
            assert!(!matches!(source.verify().await, Ok(true)), "{case}");
        }
        let count = source.query_count();
        assert_eq!(
            source.close().await,
            if case == "unconfirmed" { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent }
        );
        assert_eq!(source.query_count(), count);
    }
}

//! Exercise the selected declarations and the wire transaction together, with no server.
use super::POLICY;
use culprit_model::Result;
use culprit_pgwire_host::{generic::plan_json, trust};
use culprit_protocol::{
    CollectionStop,
    text_query::{Row, scripted::Reader},
};

fn reader(replies: impl IntoIterator<Item = Result<Vec<Row>>>) -> Reader {
    Reader { replies: replies.into_iter().collect(), ..Default::default() }
}

fn field(column: &str, value: &str) -> Row {
    Row::from_fields([(column.into(), Some(value.into()))])
}

fn empty() -> Result<Vec<Row>> {
    Ok(vec![])
}

fn interrupted() -> Result<Vec<Row>> {
    Err(CollectionStop::Cancelled.error())
}

#[tokio::test]
async fn read_only_role_requires_one_unambiguous_result_and_successful_rollback() {
    let ordinary = field("elevated", "f");
    for (rows, expected) in [
        (vec![ordinary.clone()], false),
        (vec![ordinary.clone(), ordinary.clone()], true),
        (vec![], true),
        (vec![field("elevated", "unexpected")], true),
    ] {
        let mut session = reader([empty(), Ok(rows), empty()]);
        assert_eq!(trust::on_catalog(&mut session, POLICY.plan.elevated).await.unwrap(), expected);
        assert!(session.calls[1].contains("pg_catalog.pg_roles"));
        assert_eq!(session.calls[2], "ROLLBACK");
    }
    let mut session = reader([empty(), Ok(vec![ordinary]), interrupted()]);
    assert!(trust::on_catalog(&mut session, POLICY.plan.elevated).await.is_err());
}

#[tokio::test]
async fn failed_catalog_setup_still_attempts_rollback_before_returning() {
    let mut session = reader([interrupted(), empty()]);
    assert!(trust::on_catalog(&mut session, POLICY.plan.elevated).await.is_err());
    assert_eq!(session.calls[1], "ROLLBACK");
}

#[tokio::test]
async fn incomplete_role_reads_deny_planning_and_release_the_transaction() {
    for result in [Ok(vec![field("owner", "another_role")]), Ok(vec![Row::from_fields([])]), interrupted()] {
        let mut session = reader([empty(), result, empty(), empty()]);
        assert!(trust::begin(&mut session, true, &POLICY.plan).await.is_err());
        assert!(session.calls[1].contains("AS owner"));
        assert_eq!(session.calls[2..], ["ROLLBACK", "SELECT pg_catalog.pg_advisory_unlock_all()"]);
    }
}

#[tokio::test]
async fn missing_or_noncanonical_server_versions_do_not_select_a_strategy() {
    for rows in [vec![], vec![field("v", "")], vec![field("v", "0")], vec![field("v", "150000.9")]] {
        assert!((POLICY.plan.server_version)(&mut reader([Ok(rows)])).await.is_err());
    }
    let mut session = reader([Ok(vec![field("v", "150000")])]);
    assert_eq!((POLICY.plan.server_version)(&mut session).await.unwrap(), 150_000);
}

async fn plan(session: &mut Reader) -> Result<String> {
    plan_json(session, "SELECT $1::integer", 150_000, false, &POLICY.plan).await
}

fn prepare(replies: impl IntoIterator<Item = Result<Vec<Row>>>) -> Reader {
    // Begin, restore search path, select generic mode, check for leftovers, savepoint, prepare.
    reader((0..6).map(|_| empty()).chain(replies))
}

#[tokio::test]
async fn missing_parameter_evidence_skips_explain_and_releases_the_prepared_statement() {
    let mut session = prepare([empty(), empty(), empty(), empty(), empty()]);
    assert!(plan(&mut session).await.is_err());
    assert!(session.calls[6].contains("parameter_types"));
    assert_eq!(
        session.calls[7..],
        [
            "ROLLBACK TO SAVEPOINT culprit_generic_plan",
            "DEALLOCATE culprit_generic_plan",
            "ROLLBACK",
            "SELECT pg_catalog.pg_advisory_unlock_all()",
        ]
    );
}

#[tokio::test]
async fn a_successful_explain_needs_confirmed_deallocation_rollback_and_unlock() {
    for failed in [None, Some(0), Some(1), Some(2)] {
        let result = [Ok(vec![field("n", "1")]), Ok(vec![field("QUERY PLAN", "[]")])];
        let cleanup = (0..3).map(|index| if failed == Some(index) { interrupted() } else { empty() });
        let mut session = prepare(result.into_iter().chain(cleanup));
        let outcome = plan(&mut session).await;
        assert_eq!(outcome.is_ok(), failed.is_none());
        if let Err(error) = outcome {
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        }
        assert!(session.calls[7].ends_with("EXECUTE culprit_generic_plan(NULL)"));
        assert!(session.replies.is_empty());
    }
}

#[tokio::test]
async fn native_generic_explain_uses_no_prepared_state() {
    let mut session = reader([empty(), empty(), Ok(vec![field("QUERY PLAN", "[]")]), empty(), empty()]);
    let json = plan_json(&mut session, "SELECT $1::integer", 160_000, false, &POLICY.plan).await.unwrap();
    assert_eq!(json, "[]");
    assert_eq!(session.calls[2], "EXPLAIN (FORMAT JSON, VERBOSE, GENERIC_PLAN) SELECT $1::integer");
    assert!(session.replies.is_empty());
}

#[tokio::test]
async fn a_failed_plan_and_failed_cleanup_forbid_retrying_the_session() {
    let mut session = reader([empty(), empty(), interrupted(), interrupted(), empty()]);
    let error = plan_json(&mut session, "SELECT $1::integer", 160_000, false, &POLICY.plan).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(session.calls.last().unwrap(), "SELECT pg_catalog.pg_advisory_unlock_all()");
    assert!(session.replies.is_empty());
}

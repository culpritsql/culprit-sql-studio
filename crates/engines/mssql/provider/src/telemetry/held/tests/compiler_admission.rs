use super::*;
use crate::resources::test_support::{FakeRead, replace};
use crate::value::Val;
use culprit_model::{ActivityKey, NativeActivityIdentity, identity::FocusedRequestMembership};
use culprit_mssql_knowledge::activity::reads::held::compiler_admission::fixture::replies;
use culprit_mssql_knowledge::activity::reads::held::fixture::waiter_row;
use culprit_mssql_knowledge::activity::reads::held::memory::fixture::{context, reader_with_identity};
use culprit_mssql_knowledge::request_work::mssql_request_statement_identity;
use culprit_protocol::request_work::RequestOrigin;

fn native_lookup() -> CompilerLookup {
    let authority = culprit_mssql_knowledge::local_source::fixture::test_azure_authority(&context()).unwrap();
    let read = authority.completed(&authority).unwrap();
    let actor = ActivityKey {
        session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T07:00:00.1533333".into() },
        request: Some(NativeActivityIdentity { id: "0".into(), generation: "2020-01-01T07:58:00.3066667".into() }),
        transaction: None,
    };
    let statement_identity = mssql_request_statement_identity(&"AB".repeat(64), 0, -1, 7).unwrap();
    let epoch = read.partition.native_epoch().unwrap().to_owned();
    CompilerLookup {
        origin: RequestOrigin {
            target: &read.target,
            partition: &read.partition,
            database_writable: read.database_writable,
            observed_at: &read.observed_from,
            actor: &actor,
            statement_identity: Some(&statement_identity),
            code: None,
        }
        .into_owned(),
        epoch: Some(epoch),
        query_hash: Some("0123456789ABCDEF".into()),
        shared: None,
        ran: None,
    }
}

fn capture(changed_final: bool) -> Reader<FakeRead, CompilerLookup> {
    let mut replies = replies(Some(waiter_row()), true);
    let last = if changed_final {
        replace(&context(), &[("physical_incarnation", Val::Text("changed-completion-owner".into()))])
    } else {
        context()
    };
    replies.push(Ok(vec![last]));
    Reader::new(reader_with_identity(replies, IdentityDetail::AzureDatabase), native_lookup())
}

#[tokio::test]
async fn focused_reader_binds_exact_question_raw_receipts_and_confirmed_completion() {
    let mut reader = capture(false);
    let read = reader.observe().await.unwrap();
    assert_eq!(read.membership, FocusedRequestMembership::Observed);
    assert!(read.waiter.is_some());
    assert_eq!(read.gateways.len(), 1);
    assert!(read.is_complete_scope());
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 6);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_final_owner_change_cannot_complete() {
    let mut reader = capture(true);
    reader.observe().await.unwrap();
    assert!(!reader.verify().await.unwrap());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn an_absent_or_unverified_waiter_never_declares_an_unread_gateway_population_empty() {
    for unverified in [false, true] {
        let row = if unverified {
            replace(&waiter_row(), &[("request_generation", Val::Text("2020-01-01T07:58:01".into()))])
        } else {
            replace(&waiter_row(), &[("wait_type", Val::Text("RESOURCE_SEMAPHORE".into()))])
        };
        let mut values = replies(Some(row), false);
        values.push(Ok(vec![context()]));
        let mut reader = Reader::new(reader_with_identity(values, IdentityDetail::AzureDatabase), native_lookup());
        let read = reader.observe().await.unwrap();
        assert_eq!(
            read.membership,
            if unverified { FocusedRequestMembership::Unavailable } else { FocusedRequestMembership::NotObserved }
        );
        assert!(read.waiter.is_none());
        assert!(read.gateways.is_empty());
        assert!(!read.is_complete_scope(), "no gateway query ran, so no gateway absence was established");
        assert!(reader.verify().await.unwrap());
        assert_eq!(
            reader.query_count(),
            4,
            "only owner, original request and final owner proofs; no enrichment or gateway query"
        );
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

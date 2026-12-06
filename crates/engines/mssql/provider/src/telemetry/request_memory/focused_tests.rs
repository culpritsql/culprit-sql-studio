use super::*;
use crate::{
    activity::memory::{
        focus::tests::{native_row, replies},
        tests::{context, reader_with_identity},
    },
    resources::test_support::{FakeRead, replace},
    value::{Rec, Val},
};
use culprit_mssql_knowledge::request_work::memory::capture::GrantParticipants;
use culprit_protocol::request_work::RequestOrigin;

pub(super) async fn native_lookup(row: &Rec, with_execution: bool) -> GrantLookup {
    let mut probe =
        from_reader(reader_with_identity(replies(vec![row.clone()], true), IdentityDetail::AzureDatabase), None);
    let captured = probe.observe().await.unwrap();
    let _ = probe.close().await;
    let original = captured.grants[0].request.as_ref().unwrap();
    let origin = RequestOrigin {
        target: &captured.context.target,
        partition: &captured.context.partition,
        database_writable: captured.context.database_writable,
        observed_at: &captured.context.observed_until,
        actor: &original.key,
        statement_identity: original.statement_identity.as_ref().unwrap(),
    }
    .into_owned();
    let execution = with_execution.then(|| LocalResourceReadScope::from_context(&captured.context).unwrap());
    GrantLookup { origin, epoch: captured.context.partition.native_epoch().unwrap().to_owned(), execution }
}

async fn reader(changed_owner: bool) -> GrantReader<FakeRead> {
    let mut replies = replies(vec![native_row()], true);
    if changed_owner {
        *replies.last_mut().unwrap() =
            Ok(vec![replace(&context(), &[("physical_incarnation", Val::Text("changed-native-generation".into()))])]);
    }
    from_reader(
        reader_with_identity(replies, IdentityDetail::AzureDatabase),
        Some(native_lookup(&native_row(), false).await),
    )
}

#[tokio::test]
async fn focused_memory_captures_exact_native_participation_once_with_final_owner_check() {
    let mut source = reader(false).await;
    let captured = source.observe().await.unwrap();
    assert!(captured.complete_scope);
    assert!(matches!(captured.participants, Some(GrantParticipants::Observed { .. })));
    assert_eq!(captured.grants.len(), 1);
    let grant = &captured.grants[0];
    assert_eq!(grant.requested_kibibytes.as_deref(), Some("9007199254740993"));
    assert!(grant.request.as_ref().unwrap().statement.is_available());
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_final_owner_change_cannot_complete_the_focused_source() {
    let mut source = reader(true).await;
    source.observe().await.unwrap();
    assert!(!source.verify().await.unwrap());
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

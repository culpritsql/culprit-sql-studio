use super::*;
use culprit_model::Counter;
use culprit_mssql_knowledge::activity::reads::held::memory::fixture::{context, reader_with_identity};
use culprit_mssql_knowledge::request_work::memory::capture::fixture::{native_row, replies};

pub(super) async fn native_lookup(row: &Rec, with_execution: bool) -> GrantLookup {
    let mut probe =
        from_reader(reader_with_identity(replies(vec![row.clone()], true), IdentityDetail::AzureDatabase), None);
    let captured = probe.observe().await.unwrap();
    let _ = probe.close().await;
    lookup(&captured, with_execution)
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
    assert_eq!(grant.requested_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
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

use super::*;
use crate::instance::test_support::{epoch, metadata};
use culprit_model::Counter;
use culprit_model::{ErrorCode, SharedResourceKind};
use culprit_mssql_knowledge::activity::reads::held::fixture::details;
use culprit_mssql_knowledge::activity::reads::held::memory::fixture::{columns, context, row};

fn budget() -> CollectionBudget {
    CollectionBudget { page_rows: 1, max_snapshot_rows: 64, ..Default::default() }
}

fn reader(replies: Vec<Vec<Rec>>) -> GrantReader<FakeRead> {
    let reader = ActivityReader::new(
        FakeRead::new(replies.into_iter().map(Ok).collect()),
        ReadOptions { budget: bounded_budget(&budget()), identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    );
    from_reader(reader, None)
}

fn azure_replies(native: Rec, final_context: Rec) -> Vec<Vec<Rec>> {
    vec![
        vec![culprit_mssql_knowledge::plan_cache::reads::grants::fixture::platform()],
        vec![context()],
        columns(),
        vec![native],
        vec![details(0, "SELECT * FROM dbo.orders WHERE id=42")],
        vec![final_context],
    ]
}

#[tokio::test]
async fn factory_options_admit_boxed_memory_with_its_original_local_owner_role_and_nine_query_bound() {
    for writable in ["READ_WRITE", "READ_ONLY"] {
        let owner = replace(
            &culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(3),
            &[("updateability", Val::Text(writable.into()))],
        );
        let native = replace(
            &row(),
            &[("edition", Val::Int(3)), ("major", Val::Int(16)), ("updateability", Val::Text(writable.into()))],
        );
        let mut source = reader(vec![
            vec![metadata()],
            vec![epoch(100)],
            vec![owner.clone()],
            columns(),
            vec![native],
            vec![details(0, "SELECT * FROM dbo.orders WHERE id=42")],
            vec![metadata()],
            vec![epoch(100)],
            vec![owner],
        ]);
        let captured = source.observe().await.unwrap();
        assert!(captured.context.target.database().unwrap().incarnation.is_none());
        let SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) } = &captured.context.partition
        else {
            panic!("expected qualified instance-local partition")
        };
        assert_eq!(member.kind, SharedResourceKind::Instance);
        assert!(captured.context.partition.is_qualified());
        assert_eq!(source.query_count(), 6);
        assert_eq!(captured.grants.len(), 1);
        let grant = &captured.grants[0];
        assert_eq!(grant.requested_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
        assert!(grant.request.as_ref().unwrap().statement.is_available());
        assert!(grant.workload_group_tempdb.is_none());
        assert!(source.verify().await.unwrap());
        assert_eq!(source.query_count(), 9);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn factory_options_preserve_azure_logical_and_physical_identity_after_endpoint_discovery() {
    for writable in [true, false] {
        let role = [("updateability", Val::Text(if writable { "READ_WRITE" } else { "READ_ONLY" }.into()))];
        let [row, context] = [row(), context()].map(|native| replace(&native, &role));
        let mut replies = azure_replies(row, context.clone());
        replies[1] = vec![context];
        let mut source = reader(replies);
        let captured = source.observe().await.unwrap();
        assert_eq!(captured.context.database_writable, Some(writable));
        assert_eq!(captured.context.target.database().unwrap().incarnation.as_deref(), Some("logical-guid"));
        let SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) } = &captured.context.partition
        else {
            panic!("expected qualified instance-local partition")
        };
        assert_eq!(member.kind, SharedResourceKind::Node);
        assert_eq!(member.namespace.id, "logical-guid");
        assert_eq!(member.native.id, "91487244-730d-4b83-8e49-d482241c7288");
        assert!(captured.context.partition.is_qualified());
        assert_eq!(source.query_count(), 5);
        assert_eq!(captured.grants.len(), 1);
        assert!(captured.grants[0].workload_group_tempdb.is_none());
        assert!(source.verify().await.unwrap());
        assert_eq!(source.query_count(), 6);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn endpoint_discovery_does_not_bypass_a_known_role_or_known_platform_admission() {
    let mut source = reader(vec![
        vec![culprit_mssql_knowledge::plan_cache::reads::grants::fixture::platform()],
        vec![replace(&context(), &[("updateability", Val::Null)])],
    ]);
    assert_eq!(source.observe().await.err().unwrap().code, ErrorCode::Unsupported);
    assert_eq!(source.query_count(), 2, "no column inventory or grant read follows an unknown role");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    for (field, invalid) in [("edition", Val::Int(0)), ("edition", Val::Int(73)), ("major", Val::Text("0".into()))] {
        let mut unknown = reader(vec![vec![replace(&metadata(), &[(field, invalid)])]]);
        assert_eq!(unknown.observe().await.err().unwrap().code, ErrorCode::Unsupported);
        assert_eq!(unknown.query_count(), 1);
        assert_eq!(unknown.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn changed_azure_logical_physical_or_role_identity_refuses_the_original_frame_before_sql_enrichment() {
    for (field, changed) in [
        ("incarnation", "another-logical-database"),
        ("physical_incarnation", "another-physical-database"),
        ("updateability", "READ_ONLY"),
    ] {
        let mut source = reader(azure_replies(replace(&row(), &[(field, Val::Text(changed.into()))]), context()));
        let error = source.observe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{field}");
        assert_eq!(source.query_count(), 4, "{field}: no replacement read or SQL enrichment");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn changed_final_azure_logical_or_physical_owner_cannot_verify_the_frozen_capture() {
    for field in ["incarnation", "physical_incarnation"] {
        let mut source =
            reader(azure_replies(row(), replace(&context(), &[(field, Val::Text("another-owner".into()))])));
        source.observe().await.unwrap();
        assert!(!source.verify().await.unwrap(), "{field}");
        assert_eq!(source.query_count(), 6);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

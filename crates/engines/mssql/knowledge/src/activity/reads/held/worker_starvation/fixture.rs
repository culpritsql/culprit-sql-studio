use crate::activity::reads::held::fixture::{details, metadata};
use crate::activity::reads::held::page_targets::fixture::participant;
use crate::instance::fixture::{epoch, metadata as platform};
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

pub fn authority(edition: i64) -> Vec<ReadResult<Vec<NativeRow>>> {
    if edition == 5 {
        vec![Ok(vec![crate::activity::reads::held::database_context::fixture::row(5)])]
    } else {
        vec![
            Ok(vec![platform()]),
            Ok(vec![epoch(100)]),
            Ok(vec![crate::activity::reads::held::database_context::fixture::row(3)]),
        ]
    }
}

pub fn row(edition: i64) -> NativeRow {
    let major = Val::Int(if edition == 5 { 12 } else { 16 });
    let server = [("edition", Val::Int(edition)), ("major", major), ("blocking_session_id", Val::Int(0))];
    let raw = replace(&metadata(42), &server);
    let mut fields = raw.columns().map(|(key, value)| (key.to_owned(), value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("worker_visibility".into(), Val::Int(1)),
        ("worker_row_kind".into(), Val::Int(1)),
        ("worker_task_address".into(), Val::Text("0000000000000001".into())),
        ("worker_task_state".into(), Val::Text("RUNNING".into())),
        ("worker_scheduler_id".into(), Val::Int(0)),
        ("worker_node_id".into(), Val::Int(0)),
        ("worker_scheduler_queue_count".into(), Val::Int(1)),
        ("worker_session_id".into(), Val::Int(42)),
        ("worker_request_id".into(), Val::Int(0)),
        ("worker_execution_context_id".into(), Val::Int(1)),
        ("assigned_worker_address".into(), Val::Text("0000000000000002".into())),
        ("worker_current_task_address".into(), Val::Text("0000000000000001".into())),
        ("worker_created_ms_ticks".into(), Val::Int(10)),
        ("task_bound_ms_ticks".into(), Val::Int(11)),
        ("worker_state".into(), Val::Text("RUNNING".into())),
        ("is_preemptive".into(), Val::Int(0)),
        ("worker_waiting_task_address".into(), Val::Null),
        ("worker_wait_session_id".into(), Val::Null),
        ("worker_wait_execution_context_id".into(), Val::Null),
        ("worker_wait_request_id".into(), Val::Null),
        ("worker_wait_scheduler_id".into(), Val::Null),
        ("worker_wait_node_id".into(), Val::Null),
        ("worker_wait_type".into(), Val::Null),
        ("worker_wait_ms".into(), Val::Null),
        ("worker_blocking_task_address".into(), Val::Null),
        ("worker_blocking_session_id".into(), Val::Null),
        ("worker_blocking_execution_context_id".into(), Val::Null),
    ]);
    NativeRow::of(&fields.iter().map(|(key, value)| (key.as_str(), value.clone())).collect::<Vec<_>>())
}

pub fn replies(edition: i64) -> Vec<ReadResult<Vec<NativeRow>>> {
    let mut replies =
        if edition == 5 { vec![Ok(vec![crate::plan_cache::reads::grants::fixture::platform()])] } else { vec![] };
    replies.extend(authority(edition));
    let native = row(edition);
    let check = participant(0, &native);
    replies.extend([
        Ok(vec![native]),
        Ok(vec![check.clone()]),
        Ok(vec![details(42, "SELECT value FROM dbo.orders WHERE id=42")]),
        Ok(vec![check]),
    ]);
    replies.extend(authority(edition));
    replies.extend(authority(edition));
    replies
}

pub async fn context_from_owner(edition: i64, shared: bool) -> NativeReadContext {
    let mut replies =
        if edition == 5 { vec![Ok(vec![crate::plan_cache::reads::grants::fixture::platform()])] } else { vec![] };
    replies.extend(authority(edition));
    let mut io = FakeRead::new(replies).with_generation(1);
    let owner = crate::local_source::Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
    let mut context = owner.completed(&owner).unwrap();
    if shared {
        let member = owner.source_instance().unwrap();
        context.target = CollectionTarget::Shared(member.clone());
        context.partition = if let Some(instance) = &owner.instance {
            SourcePartition::InstanceLocal { member: Some(member), epoch: Some(instance.capture_epoch().unwrap()) }
        } else {
            owner.source_partition().unwrap()
        };
        context.database_writable = None;
    }
    context
}

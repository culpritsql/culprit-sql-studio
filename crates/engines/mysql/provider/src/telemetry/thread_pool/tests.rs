use super::*;
use crate::{
    native::galera::tests::{UID, context_rows, resource},
    read::test_support::Read,
    rows::Rec,
};
use culprit_core::{
    read_adapter::bind_mysql_frozen,
    telemetry::{CollectionRequest, CollectionSelection, CollectionSubject, SnapshotDataset},
};
use mysql_async::Value;

const AT: &str = "2026-11-13T10:00:00.123456Z";

fn owner(mode: &str, groups: u32, visible: bool) -> Vec<Result<Vec<Rec>>> {
    let mut replies = context_rows(AT);
    replies[1] = Ok(vec![Rec::from_values(vec![
        ("server_uid", Value::from(UID)),
        ("handling", Value::from(mode)),
        ("groups_configured", Value::from(groups.to_string())),
        ("groups_visible", Value::from(u32::from(visible))),
    ])]);
    replies
}
fn group(id: u32) -> Rec {
    Rec::from_values(vec![
        ("group_id", id.into()),
        ("active_threads", 1.into()),
        ("standby_threads", 0.into()),
        ("queue_length", 5.into()),
        ("is_stalled", 1.into()),
    ])
}
fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Shared { resource: resource() },
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: budget(),
    }
}

fn reader(replies: Vec<Result<Vec<Rec>>>) -> Reader<Read> {
    Reader {
        io: Read::with(replies).with_native_phases().with_query_budget(17, 7),
        owner: None,
        expected: resource(),
        limit: budget().max_snapshot_rows,
    }
}

#[tokio::test]
async fn frozen_capture_uses_one_group_read_and_verifies_ownership_and_configuration_before_completion() {
    let mut replies = owner("pool-of-threads", 2, true);
    replies.push(Ok(vec![group(1), group(0)]));
    replies.extend(owner("pool-of-threads", 2, true));
    replies.extend(owner("pool-of-threads", 3, true));
    let mut reader = reader(replies);
    let frame = bind_mysql_frozen(reader.observe().await.unwrap(), &request()).unwrap();
    let snapshot = frame.description.observation.snapshot().unwrap();
    assert_eq!(snapshot.records, 2);
    assert!(snapshot.sources[0].complete_scope);
    assert_eq!(frame.records.len(), 2);
    assert!(!reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 17);
    assert_eq!(
        reader
            .io
            .queries
            .iter()
            .filter(|(sql, _, _)| sql.contains("FROM information_schema.THREAD_POOL_GROUPS"))
            .count(),
        1
    );
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn resource_cap_permission_and_inactive_pool_preserve_native_coverage() {
    use culprit_model::SourceState;
    for (mode, groups, visible, state) in [
        ("one-thread-per-connection", 1, true, SourceState::NotApplicable),
        ("pool-of-threads", 129, true, SourceState::Unavailable),
        ("pool-of-threads", 2, false, SourceState::Unavailable),
        ("pool-of-threads", 2, true, SourceState::Partial),
    ] {
        let mut replies = owner(mode, groups, visible);
        if state == SourceState::Partial {
            replies.push(Ok(vec![group(0)]));
        }
        replies.extend(owner(mode, groups, visible));
        let frame = bind_mysql_frozen(reader(replies).observe().await.unwrap(), &request()).unwrap();
        assert_eq!(frame.description.observation.snapshot().unwrap().sources[0].state, state);
    }
    let mut replies = owner("pool-of-threads", 1, true);
    replies.push(Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "denied")));
    replies.extend(owner("pool-of-threads", 1, true));
    let frame = bind_mysql_frozen(reader(replies).observe().await.unwrap(), &request()).unwrap();
    assert_eq!(
        frame.description.observation.snapshot().unwrap().sources[0].error_code,
        Some(ErrorCode::PermissionDenied)
    );
}

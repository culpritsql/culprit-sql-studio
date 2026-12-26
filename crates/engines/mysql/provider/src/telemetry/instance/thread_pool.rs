use super::*;
use culprit_model::ErrorCode;
use culprit_mysql_knowledge::reads::capture::thread_pool::budget;
type Reader<R> = InstanceReader<R, ThreadPool>;

use crate::rows::Value;
use crate::{
    native::galera::tests::{UID, context_rows, resource},
    read::test_support::Read,
    rows::Rec,
};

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
        ("active_threads", 1_u32.into()),
        ("standby_threads", 0_u32.into()),
        ("queue_length", 5_u32.into()),
        ("is_stalled", 1_u32.into()),
    ])
}
fn reader(replies: Vec<Result<Vec<Rec>>>) -> Reader<Read> {
    Reader {
        io: Read::with(replies).with_native_phases().with_query_budget(17, 7),
        context: None,
        expected: resource(),
        limit: budget().max_snapshot_rows as usize,
    }
}

#[tokio::test]
async fn frozen_capture_uses_one_group_read_and_verifies_ownership_and_configuration_before_completion() {
    let mut replies = owner("pool-of-threads", 2, true);
    replies.push(Ok(vec![group(1), group(0)]));
    replies.extend(owner("pool-of-threads", 2, true));
    replies.extend(owner("pool-of-threads", 3, true));
    let mut reader = reader(replies);
    let FrozenCapture::ThreadPool { groups, coverage, .. } = reader.observe().await.unwrap() else {
        panic!("thread-pool capture")
    };
    assert_eq!(coverage.records, 2);
    assert!(coverage.complete_scope);
    assert_eq!(groups.len(), 2);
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
        let FrozenCapture::ThreadPool { coverage, .. } = reader(replies).observe().await.unwrap() else {
            panic!("thread-pool capture")
        };
        assert_eq!(coverage.state, state);
    }
    let mut replies = owner("pool-of-threads", 1, true);
    replies.push(Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "denied")));
    replies.extend(owner("pool-of-threads", 1, true));
    let FrozenCapture::ThreadPool { coverage, .. } = reader(replies).observe().await.unwrap() else {
        panic!("thread-pool capture")
    };
    assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(coverage.missing_right, Some(culprit_model::MissingRight::Named { rights: vec!["PROCESS".into()] }));
}

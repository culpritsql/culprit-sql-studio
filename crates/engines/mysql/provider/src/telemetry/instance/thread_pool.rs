use super::*;
use culprit_model::ErrorCode;
use culprit_mysql_knowledge::reads::capture::thread_pool::budget;
use culprit_protocol::CollectionStop;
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
    group_with(id, 5, true)
}
fn group_with(id: u32, queued: u32, is_stalled: bool) -> Rec {
    Rec::from_values(vec![
        ("group_id", id.into()),
        ("active_threads", 1_u32.into()),
        ("standby_threads", 0_u32.into()),
        ("queue_length", queued.into()),
        ("is_stalled", u32::from(is_stalled).into()),
    ])
}
fn reader(replies: Vec<Result<Vec<Rec>>>) -> Reader<Read> {
    Reader {
        io: Read::with(replies).with_native_phases().with_query_budget(budget().max_queries, 7),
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
    assert_eq!(reader.query_count(), budget().max_queries);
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
/// The server puts the group that stands still first.
#[tokio::test]
async fn an_answer_with_too_many_groups_in_trouble_keeps_the_first_ones_and_says_that_it_is_cut() {
    use culprit_mysql_knowledge::thread_pool::MAX_GROUPS;
    let mut replies = owner("pool-of-threads", 4 * MAX_GROUPS, true);
    replies.push(Ok((0..=MAX_GROUPS).map(|at| group(2 * MAX_GROUPS - at)).collect()));
    replies.extend(owner("pool-of-threads", 4 * MAX_GROUPS, true));
    let mut reader = reader(replies);
    let FrozenCapture::ThreadPool { groups, coverage, .. } = reader.observe().await.unwrap() else {
        panic!("thread-pool capture")
    };
    assert_eq!((groups.len() as u32, coverage.stopped), (MAX_GROUPS, Some(CollectionStop::RowLimit)));
    assert!(!coverage.complete_scope);
    assert!(groups.iter().all(|group| group.stalled_group().is_some() && group.group > MAX_GROUPS));
}

/// The groups that take their work come last, so one of them shows that all behind it do too.
#[tokio::test]
async fn one_working_group_at_the_end_of_the_answer_shows_that_the_others_work() {
    use culprit_mysql_knowledge::thread_pool::MAX_GROUPS;
    let mut replies = owner("pool-of-threads", 4 * MAX_GROUPS, true);
    let works = (0..MAX_GROUPS - 1).map(|id| group_with(id, 0, false));
    replies.push(Ok([group(1_500), group_with(700, 1, false)].into_iter().chain(works).collect()));
    replies.extend(owner("pool-of-threads", 4 * MAX_GROUPS, true));
    let mut reader = reader(replies);
    let FrozenCapture::ThreadPool { groups, coverage, .. } = reader.observe().await.unwrap() else {
        panic!("thread-pool capture")
    };
    assert_eq!(groups.iter().map(|group| group.group).collect::<Vec<_>>(), [700, 1_500]);
    assert!(coverage.fully_observed());
}

#[tokio::test]
async fn resource_cap_permission_and_inactive_pool_preserve_native_coverage() {
    use culprit_model::SourceState;
    for (mode, groups, visible, state) in [
        ("one-thread-per-connection", 1, true, SourceState::NotApplicable),
        ("pool-of-threads", 2, false, SourceState::Unavailable),
        ("pool-of-threads", 2, true, SourceState::Collected),
        ("pool-of-threads", 2, true, SourceState::Empty),
    ] {
        let mut replies = owner(mode, groups, visible);
        match state {
            SourceState::Collected => replies.push(Ok(vec![group(0)])),
            SourceState::Empty => replies.push(Ok(vec![group_with(0, 0, false), group_with(1, 0, false)])),
            _ => {}
        }
        replies.extend(owner(mode, groups, visible));
        let FrozenCapture::ThreadPool { coverage, .. } = reader(replies).observe().await.unwrap() else {
            panic!("thread-pool capture")
        };
        assert_eq!(coverage.state, state);
        assert!(coverage.stopped.is_none());
    }
    // The pool of Windows has no such groups, which doesn't show that they work.
    let mut replies = owner("pool-of-threads", 1, true);
    replies.push(Ok(vec![]));
    replies.extend(owner("pool-of-threads", 1, true));
    let FrozenCapture::ThreadPool { coverage, .. } = reader(replies).observe().await.unwrap() else {
        panic!("thread-pool capture")
    };
    assert_eq!(coverage.error_code, Some(ErrorCode::Unsupported));

    let mut replies = owner("pool-of-threads", 1, true);
    replies.push(Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "denied")));
    replies.extend(owner("pool-of-threads", 1, true));
    let FrozenCapture::ThreadPool { coverage, .. } = reader(replies).observe().await.unwrap() else {
        panic!("thread-pool capture")
    };
    assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(coverage.missing_right, Some(culprit_model::MissingRight::Named { rights: vec!["PROCESS".into()] }));
}

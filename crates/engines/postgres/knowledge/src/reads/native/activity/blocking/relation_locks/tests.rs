use super::*;
use crate::fixtures::blocking_rows::{Reader, activity_frame, metadata};
use culprit_model::blocking::OutputBlockingIssue;
use culprit_protocol::{activity::NativeRelationLockEdge, blocking::output::OutputLock};
use std::collections::BTreeSet;
fn frame() -> ActivityFrame {
    activity_frame(vec![metadata(10, "42", true), metadata(20, "42", true), metadata(30, "42", false)])
}
/// Two of the three sessions of the frame.
fn visited() -> BTreeSet<usize> {
    [0, 1].into()
}
fn row(pid: u32, mode: &str, owner: u32, pending: Option<&str>) -> Row {
    let owners = serde_json::json!([{"pid":owner.to_string(),"actor_matches":true,"active":true,"wait_event_type":null,"wait_event":null,"single_backend":true,"granted":["AccessShareLock"],"waiting":pending.into_iter().collect::<Vec<_>>() }]);
    Row::from_fields([
        ("pid".into(), Some(pid.to_string())),
        ("observed_at".into(), Some("2020-01-01T06:00:01Z".into())),
        ("waiter_matches".into(), Some("true".into())),
        ("single_backend".into(), Some("true".into())),
        ("actor_rows".into(), Some("3".into())),
        ("snapshot_rows".into(), Some("6".into())),
        ("blockers_complete".into(), Some("true".into())),
        ("locktype".into(), Some("relation".into())),
        ("mode".into(), Some(mode.into())),
        ("database_oid".into(), Some("42".into())),
        ("relation_oid".into(), Some("12345".into())),
        ("object".into(), Some("public.orders".into())),
        ("index_name".into(), None),
        ("elapsed_ms".into(), Some("1000".into())),
        ("owners".into(), Some(owners.to_string())),
    ])
}
fn change(row: Row, field: &str, value: &str) -> Row {
    let fields = [
        "pid",
        "observed_at",
        "waiter_matches",
        "single_backend",
        "actor_rows",
        "snapshot_rows",
        "blockers_complete",
        "locktype",
        "mode",
        "database_oid",
        "relation_oid",
        "object",
        "index_name",
        "elapsed_ms",
        "owners",
    ];
    Row::from_fields(
        fields.into_iter().map(|name| (name.into(), if name == field { Some(value.into()) } else { row.text(name) })),
    )
}
#[tokio::test]
async fn one_look_at_the_locks_keeps_every_wait_and_every_lock_on_the_relations_that_somebody_waits_for() {
    let mut frame = frame();
    let visited = visited();
    let mut reader = Reader::new(vec![Ok(vec![
        row(10, "AccessShareLock", 20, Some("AccessExclusiveLock")),
        row(20, "AccessExclusiveLock", 30, None),
    ])]);
    assert!(!read(&mut reader, &mut frame, MIN_LOCK_VERSION, &visited).await.unwrap());
    assert_eq!(reader.calls.len(), 1);
    let (sql, limit) = &reader.calls[0];
    assert_eq!(*limit, 2);
    assert_eq!(sql.matches("pg_catalog.pg_locks").count(), 1);
    assert_eq!(sql.matches("pg_catalog.pg_blocking_pids(").count(), 1);
    // A limit would leave out a lock by chance, and with it the holder. Only the owners in one answer have one.
    assert_eq!(sql.matches("LIMIT ").count(), 1);
    assert!(sql.contains("ORDER BY owner LIMIT 64) x"));
    for guard in [
        "a.backend_start=t.backend_start",
        "a.query_start IS NOT DISTINCT FROM t.query_start",
        "a.xact_start IS NOT DISTINCT FROM t.xact_start",
        "m.database=w.database AND m.relation=w.relation",
        "WHERE t.selected",
        "a.leader_pid IN (SELECT pid FROM targets)",
        "worker.leader_pid=a.pid",
        "WHERE l.pid IN (SELECT pid FROM current_actors) AND (l.locktype='relation' OR NOT l.granted)",
        "(l.database,l.relation) IN (SELECT w.database,w.relation FROM waits w WHERE w.locktype='relation')",
        "FROM relevant_locks WHERE locktype='relation' GROUP BY pid,database,relation",
    ] {
        assert!(sql.contains(guard), "{guard}");
    }
    assert!(!sql.contains("a.query,") && !sql.contains("SELECT a.* FROM targets"));
    let point = frame.locks[0].native.as_deref().unwrap();
    assert!(point.is_valid_for(&frame.records[0].facts.as_ref().unwrap().key));
    assert_eq!(point.resource.as_ref().unwrap().relation_oid, "12345");
    assert_eq!(point.edge(&point.blockers[0]), NativeRelationLockEdge::PendingOnlyConflict);
    let gate = frame.locks[1].native.as_deref().unwrap();
    assert_eq!(gate.edge(&gate.blockers[0]), NativeRelationLockEdge::GrantedConflict);
}
#[tokio::test]
async fn many_locks_and_many_parallel_workers_leave_the_queue_known() {
    let mut frame = frame();
    let visited = visited();
    let many = |row| change(change(row, "snapshot_rows", "5000"), "actor_rows", "600");
    let mut reader = Reader::new(vec![Ok(vec![
        many(row(10, "AccessShareLock", 20, Some("AccessExclusiveLock"))),
        many(row(20, "AccessExclusiveLock", 30, None)),
    ])]);
    assert!(!read(&mut reader, &mut frame, MIN_LOCK_VERSION, &visited).await.unwrap(), "nothing was left out");
    let edges: Vec<_> = frame.locks.iter().map(|lock| lock.native.as_deref().unwrap()).collect();
    assert_eq!(edges[0].edge(&edges[0].blockers[0]), NativeRelationLockEdge::PendingOnlyConflict);
    assert_eq!(edges[1].edge(&edges[1].blockers[0]), NativeRelationLockEdge::GrantedConflict);
    assert_eq!((edges[0].snapshot_rows, edges[0].actor_rows), (5000, 600));
}
#[tokio::test]
async fn a_cut_list_of_owners_and_a_changed_waiter_stay_unknown_and_are_no_queue() {
    for (field, value, limited) in
        [("blockers_complete", "false", true), ("waiter_matches", "false", false), ("single_backend", "false", false)]
    {
        let mut frame = frame();
        let visited = visited();
        let mut reader = Reader::new(vec![Ok(vec![
            {
                let changed = change(row(10, "AccessShareLock", 20, Some("AccessExclusiveLock")), field, value);
                if field == "waiter_matches" { change(changed, "single_backend", "false") } else { changed }
            },
            row(20, "AccessExclusiveLock", 30, None),
        ])]);
        assert_eq!(read(&mut reader, &mut frame, MIN_LOCK_VERSION, &visited).await.unwrap(), limited);
        let point = frame.locks[0].native.as_deref().unwrap();
        assert_eq!(point.edge(&point.blockers[0]), NativeRelationLockEdge::Unknown);
        let unsent = point.output_for(&point.blockers[0].owner()).err();
        assert_eq!(unsent, Some(OutputBlockingIssue::LockEvidenceLimited), "{field}");
        assert_eq!(reader.calls.len(), 1);
    }
}
#[tokio::test]
async fn a_look_at_the_locks_may_not_contradict_itself() {
    let mut frame = frame();
    let visited = visited();
    let rows = vec![row(10, "AccessShareLock", 20, None), row(20, "AccessExclusiveLock", 30, None)];
    read(&mut Reader::new(vec![Ok(rows)]), &mut frame, MIN_LOCK_VERSION, &visited).await.unwrap();
    let key = &frame.records[0].facts.as_ref().unwrap().key;
    let is_valid = |change: fn(&mut PostgresLockPoint)| {
        let mut point = frame.locks[0].native.as_deref().unwrap().clone();
        change(&mut point);
        point.is_valid_for(key)
    };
    assert!(is_valid(|_| ()));
    assert!(!is_valid(|point| point.waiter_matches = false), "nobody was found, but it has one process");
    assert!(!is_valid(|point| point.actor_rows = 0));
    assert!(!is_valid(|point| point.snapshot_rows = 0), "it names a lock without having seen one");
    assert!(is_valid(|point| {
        (point.snapshot_rows, point.resource, point.requested_mode) = (0, None, None);
    }));
}
#[tokio::test]
async fn missing_duplicate_foreign_or_malformed_result_and_native_failure_never_start_another_read() {
    let first = row(10, "AccessShareLock", 20, Some("AccessExclusiveLock"));
    let second = row(20, "AccessExclusiveLock", 30, None);
    for rows in [
        vec![first.clone()],
        vec![first.clone(), first.clone()],
        vec![change(first.clone(), "pid", "99"), second.clone()],
        vec![
            change(
                first.clone(),
                "owners",
                "[{\"pid\":\"99\",\"actor_matches\":true,\"single_backend\":true,\"granted\":[],\"waiting\":[]}]",
            ),
            second.clone(),
        ],
        vec![change(first.clone(), "observed_at", "2020-01-01T05:59:59Z"), second.clone()],
    ] {
        let mut frame = frame();
        let visited = visited();
        let mut reader = Reader::new(vec![Ok(rows)]);
        assert!(read(&mut reader, &mut frame, MIN_LOCK_VERSION, &visited).await.is_err());
        assert_eq!(reader.calls.len(), 1);
    }
    let mut frame = frame();
    let visited = visited();
    let mut reader = Reader::new(vec![Err(CollectionStop::TimedOut.error())]);
    let error = read(&mut reader, &mut frame, MIN_LOCK_VERSION, &visited).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    assert_eq!(reader.calls.len(), 1);
    assert!(frame.locks.is_empty());
}
#[test]
fn actual_unpolled_relation_read_future_and_output_have_finite_storage_without_a_database() {
    let mut frame = frame();
    let visited = visited();
    let mut reader = Reader::new(vec![]);
    let future = read(&mut reader, &mut frame, MIN_LOCK_VERSION, &visited);
    let storage = std::mem::size_of_val(&future);
    drop(future);
    assert!(storage <= 4096, "actual read future stores {storage} bytes");
    assert!(std::mem::size_of::<Result<bool>>() <= 128);
    assert!(reader.calls.is_empty());
}

#[tokio::test]
async fn matched_actor_output_wait_is_from_the_existing_lock_point_not_an_earlier_activity_wait() {
    let mut frame = frame();
    let visited = visited();
    // Use the active gate actor20 as owner of waiter10; its previous Activity wait was Lock, not ClientWrite.
    let native=change(row(10,"AccessExclusiveLock",20,None),"owners",&serde_json::json!([{"pid":"20","actor_matches":true,"single_backend":true,"active":true,"wait_event_type":"Client","wait_event":"ClientWrite","granted":["AccessShareLock"],"waiting":[]}]).to_string());
    let mut reader = Reader::new(vec![Ok(vec![native, row(20, "AccessExclusiveLock", 30, None)])]);
    read(&mut reader, &mut frame, MIN_LOCK_VERSION, &visited).await.unwrap();
    assert_eq!(reader.calls.len(), 1);
    assert_eq!(reader.calls[0].0.matches("pg_catalog.pg_locks").count(), 1);
    assert!(reader.calls[0].0.contains("a.wait_event_type,a.wait_event"));
    let point = frame.records[0].facts.as_ref().unwrap().wait.as_ref().unwrap().resources.as_ref().unwrap()[0]
        .native
        .as_deref()
        .unwrap();
    let context = point.blockers[0].output_context.as_ref().unwrap();
    assert_eq!(context.native_wait.as_deref(), Some("Client: ClientWrite"));
    assert_eq!(context.current_requests, Some(culprit_model::Counter::new(1)));
    assert!(context.wait_ms.is_none());
    assert_eq!(context.actor.as_ref(), frame.records[1].facts.as_ref().map(|facts| &facts.key));
}

#[tokio::test]
async fn a_server_that_does_not_say_since_when_somebody_waits_is_not_asked() {
    let mut reader = Reader::new(vec![]);
    assert!(!read(&mut reader, &mut frame(), MIN_LOCK_VERSION - 1, &visited()).await.unwrap());
    assert!(!read(&mut reader, &mut frame(), MIN_LOCK_VERSION, &BTreeSet::new()).await.unwrap(), "nobody waits");
    assert!(reader.calls.is_empty());
}

#[tokio::test]
async fn the_wait_duration_and_the_conflicting_grant_belong_to_the_observed_lock() {
    use crate::fixtures::scripted::lock_point;
    use crate::secondary_recovery::PostgresRelationLockMode::AccessShare;

    for (resource, mode, elapsed, relation) in
        [("relation", "AccessExclusiveLock", 60_000, true), ("transactionid", "ShareLock", 1, false)]
    {
        let mut frame = activity_frame(vec![metadata(42, "42", true), metadata(43, "42", false)]);
        // A transaction can hold a grant even while its session is idle.
        let owner = frame.records[1].facts.as_mut().unwrap();
        owner.key.request = None;
        owner.statement_identity = None;
        let observed = lock_point(resource, mode, &[("43", true), ("44", false)]);
        let mut reader = Reader::new(vec![Ok(vec![observed])]);
        read(&mut reader, &mut frame, MIN_LOCK_VERSION, &[0].into()).await.unwrap();
        let wait = frame.records[0].facts.as_ref().unwrap().wait.as_ref().unwrap();
        assert_eq!(wait.elapsed_ms.unwrap().get(), elapsed);
        let point = frame.locks[0].native.as_ref().unwrap();
        assert_eq!(point.resource.is_some(), relation);
        let matching = &point.blockers[0];
        let unrelated = &point.blockers[1];
        assert!(unrelated.actor.is_none() && unrelated.granted_modes.is_empty());
        if relation {
            assert_eq!(matching.granted_modes, [AccessShare]);
            assert_eq!(point.edge(matching), NativeRelationLockEdge::GrantedConflict);
        } else {
            assert!(matching.granted_modes.is_empty());
            assert_eq!(point.edge(matching), NativeRelationLockEdge::Unknown);
        }
    }
}

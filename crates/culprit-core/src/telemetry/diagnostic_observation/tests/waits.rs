use super::{
    ActivityBlockingStatus, ActivityCondition, ActivityObservation, ActivityScopeBasis, ActivityWait,
    CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticEvidenceRef,
    DiagnosticFocus, DiagnosticLifecycle, DiagnosticObservationUpdate, DiagnosticSignal, SourceObservation, actor,
    after_fifteen_quiet_minutes, frame, frame_for, from_changed_source, lock_wait_actor, observe, observe_again,
};
use crate::telemetry::{
    ActivityBlockingFocusResult, ActivityFrameEvidence, ActivitySessionContext, SessionNativeContext,
    activity::tests::native_session_context,
};
use culprit_checks::blocking::remember_texts;
use culprit_model::{
    ActivityKey, Counter, EngineId, MeasurementScope, NativeActivityIdentity, identity::SessionLifecycle,
    plan::DefinitionPayload,
};
use culprit_mysql_knowledge::session_context::MysqlSessionContext;
use culprit_portable_roster::engine_ids::{MYSQL, POSTGRES, YUGABYTE};
use culprit_postgres_knowledge::family::activity_point::BackendSample;
use culprit_protocol::{
    ActivityWaitOwner, CollectionStop, DiagnosticAnalysisStatus, SourcePartition, UnknownWaitOwner,
    activity::{ChainAnswer, ChainAnswers, ChainMember, CountedSessions, CountedWaiters, UnnamedWaiters},
    blocking::{CaseLink, KnownBy, WaitHead},
    collector_fleet::DiagnosticAnalysisIssue,
};

pub(super) fn session(id: &str) -> ActivityWaitOwner {
    ActivityWaitOwner::Session { id: id.into(), generation: Some(actor().key.session.generation) }
}

/// A request that waits for a lock, and for how long it has.
pub(super) fn waiter(id: &str, owner: Option<ActivityWaitOwner>, waited_ms: u64) -> ActivityObservation {
    let mut row = lock_wait_actor();
    row.key.session.id = id.into();
    row.blocking_status = ActivityBlockingStatus::Known;
    row.elapsed_ms = Some(Counter::new(waited_ms + 20));
    let wait = row.wait.as_mut().unwrap();
    wait.elapsed_ms = Some(Counter::new(waited_ms));
    wait.owners = owner.into_iter().collect();
    row
}

pub(super) fn behind(id: &str, owner: &str) -> ActivityObservation {
    waiter(id, Some(session(owner)), 1_000)
}

/// A session that runs nothing and still has this transaction open.
pub(super) fn idle(id: &str, transaction: &str) -> ActivityObservation {
    let mut row = actor();
    row.key.session.id = id.into();
    row.key.request = None;
    row.key.transaction = Some(transaction.into());
    row.statement_identity = None;
    row.request_counters = None;
    row.idle = true;
    row.scope = ActivityScopeBasis::TransactionDatabase;
    row.open_transactions = Some(1);
    row.elapsed_ms = None;
    row.wait = None;
    row
}

fn unnamed() -> Option<ActivityWaitOwner> {
    Some(ActivityWaitOwner::Unknown { native_id: "-5".into(), reason: UnknownWaitOwner::Other })
}

fn only(episodes: &[DiagnosticEpisode]) -> &DiagnosticEpisode {
    let [episode] = episodes else { panic!("one case, not {}", episodes.len()) };
    episode
}

fn head(episode: &DiagnosticEpisode) -> Option<(&ActivityWaitOwner, Option<&str>)> {
    let DiagnosticSignal::LockWait { head, .. } = &episode.signal else { panic!("a lock wait") };
    head.as_ref().map(|head| (&head.owner, head.transaction.as_deref()))
}

#[test]
fn eighteen_sessions_behind_one_are_one_case_that_names_whom_they_wait_for() {
    let mut rows: Vec<_> = (60..77).map(|id| behind(&id.to_string(), "51")).collect();
    rows.extend([waiter("80", Some(session("60")), 5_000), idle("51", "9001")]);
    let first = observe(&frame(1, rows, true), None);
    let case = only(&first.checkpoint.episodes);
    assert_eq!(head(case), Some((&session("51"), Some("9001"))));
    assert_eq!(case.signal.activity_key().unwrap().session.id, "80", "it waited longest");
    let [(id, DiagnosticFocus::Blocking { focus, .. })] = first.focuses.as_slice() else { panic!("one question") };
    assert_eq!((id, &focus.original.key.session.id), (&case.id, &"80".to_owned()));
}

#[test]
fn a_case_goes_on_with_the_same_head_whoever_waits_then() {
    let first = observe(&frame(1, vec![behind("60", "51"), behind("61", "51"), idle("51", "9001")], true), None);
    let opened = only(&first.checkpoint.episodes);
    let next = observe(&frame(2, vec![behind("70", "51"), idle("51", "9001")], true), Some(&first.checkpoint));
    let case = only(&next.checkpoint.episodes);
    assert_eq!((&case.id, case.lifecycle, &case.first), (&opened.id, DiagnosticLifecycle::Active, &opened.first));
    assert!(case.last_seen_at > opened.last_seen_at && case.latest != opened.latest);
    let [(_, DiagnosticFocus::Blocking { focus, .. })] = next.focuses.as_slice() else { panic!("one question") };
    assert_eq!(focus.original.key.session.id, "70", "the question is about somebody who still waits");
    assert_eq!(next.revisions.len(), 1);
}

#[test]
fn a_new_transaction_of_the_same_session_is_a_new_case() {
    let first = observe(&frame(1, vec![behind("60", "51"), idle("51", "9001")], true), None);
    let opened = only(&first.checkpoint.episodes);
    let next = observe(&frame(2, vec![behind("60", "51"), idle("51", "9002")], true), Some(&first.checkpoint));
    let case = only(&next.checkpoint.episodes);
    assert_ne!(case.id, opened.id);
    assert_eq!(head(case), Some((&session("51"), Some("9002"))));
    let ended = next.revisions.iter().find(|revision| revision.episode.id == opened.id).unwrap();
    assert_eq!(ended.episode.lifecycle, DiagnosticLifecycle::Resolved);
}

#[test]
fn a_case_ends_only_when_a_complete_poll_shows_that_nobody_waits_behind_its_head() {
    let first = observe(&frame(1, vec![behind("60", "51"), idle("51", "9001")], true), None);
    let after = |rows: Vec<ActivityObservation>, complete: bool| {
        let next = observe(&frame(2, rows, complete), Some(&first.checkpoint));
        let id = &only(&first.checkpoint.episodes).id;
        next.revisions.iter().find(|revision| revision.episode.id == *id).unwrap().episode.lifecycle
    };
    use DiagnosticLifecycle::{Resolved, Uncertain};
    assert_eq!(after(vec![idle("51", "9001")], true), Resolved, "the head can stay as long as nobody waits for it");
    assert_eq!(after(vec![], true), Resolved);
    assert_eq!(after(vec![], false), Uncertain);
    assert_eq!(after(vec![behind("61", "40"), idle("40", "9003")], true), Resolved, "they wait for somebody else");
    assert_eq!(after(vec![behind("61", "40")], true), Uncertain, "40 may wait for 51, because the poll didn't see it");
    assert_eq!(after(vec![waiter("61", unnamed(), 10)], true), Uncertain);
    let mut hidden = actor();
    hidden.wait = None;
    hidden.blocking_status = ActivityBlockingStatus::Unknown;
    assert_eq!(after(vec![hidden], true), Uncertain, "the poll doesn't know whether this one waits");
}

#[test]
fn whoever_only_waited_opens_no_second_case_and_whoever_ran_for_long_does() {
    let long = 400_000;
    let mut own = waiter("61", Some(session("51")), 1_000);
    own.elapsed_ms = Some(Counter::new(long));
    let rows = vec![waiter("60", Some(session("51")), long), own, idle("51", "9001")];
    let first = observe_again(&frame(1, rows, true));
    let conditions: Vec<_> = first
        .checkpoint
        .episodes
        .iter()
        .map(|episode| match &episode.signal {
            DiagnosticSignal::Activity { key, condition, .. } => (key.session.id.as_str(), Some(*condition)),
            signal => (signal.activity_key().unwrap().session.id.as_str(), None),
        })
        .collect();
    assert_eq!(conditions.len(), 2);
    assert!(conditions.contains(&("60", None)), "blocked, long and behind an idle transaction, in one case");
    assert!(conditions.contains(&("61", Some(ActivityCondition::LongRunning))));

    // A case that was open before the request had to wait keeps its evidence up to date.
    let mut busy = actor();
    busy.key.session.id = "60".into();
    busy.wait = None;
    busy.elapsed_ms = Some(Counter::new(long));
    let running = observe_again(&frame(1, vec![busy], true));
    let mut waits = waiter("60", Some(session("51")), long);
    waits.elapsed_ms = Some(Counter::new(long + 10));
    let next = observe(&frame(2, vec![waits, idle("51", "9001")], true), Some(&running.checkpoint));
    let open = next.checkpoint.episodes.iter().find(|episode| episode.id == only(&running.checkpoint.episodes).id);
    assert_eq!(open.unwrap().lifecycle, DiagnosticLifecycle::Active);
}

/// A change of a table can copy rows for an hour before it waits. The server doesn't say since when it waits.
#[test]
fn a_long_request_whose_wait_nobody_measured_has_a_case_for_its_wait_or_for_its_work_and_never_both() {
    let row = |elapsed_ms, waits: bool| {
        let mut row = waiter("60", Some(session("51")), 0);
        row.elapsed_ms = Some(Counter::new(elapsed_ms));
        if waits {
            row.wait.as_mut().unwrap().elapsed_ms = None;
        } else {
            (row.waiting_on_lock, row.wait) = (None, None);
        }
        vec![row, idle("51", "9001")]
    };
    let before = observe(&frame(1, row(250_000, false), true), None);
    let once = observe(&frame(2, row(310_000, true), true), Some(&before.checkpoint));
    assert!(once.checkpoint.episodes.is_empty(), "all of it can have been this wait, and the wait can be short");
    let after = |waits| observe(&frame(3, row(370_000, waits), true), Some(&once.checkpoint)).checkpoint.episodes;
    assert!(matches!(only(&after(true)).signal, DiagnosticSignal::LockWait { .. }));
    let long = only(&after(false)).signal.clone();
    assert!(matches!(long, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. }));
}

/// Somebody turns on the list of such locks while many wait for one. Whoever comes later is in the list.
#[test]
fn a_case_without_a_name_goes_on_when_the_server_begins_to_list_the_locks_and_names_the_holder() {
    let unlisted = |id: u32| {
        let owner = ActivityWaitOwner::Unknown { native_id: "a table".into(), reason: UnknownWaitOwner::NotListed };
        waiter(&id.to_string(), Some(owner), 30_000)
    };
    let first = observe(&frame(1, (60..90).map(unlisted).collect(), true), None);
    let opened = only(&first.checkpoint.episodes);
    assert_eq!((head(opened), first.focuses.len()), (None, 1));
    let rows = (100..130).map(|id| behind(&id.to_string(), "51")).chain([idle("51", "9001")]);
    let next = observe(&frame(2, rows.collect(), true), Some(&first.checkpoint));
    let case = only(&next.checkpoint.episodes);
    assert_eq!((&case.id, case.lifecycle), (&opened.id, DiagnosticLifecycle::Active));
    assert_eq!(case.queue.as_ref().unwrap().head.as_ref().unwrap().owner, session("51"));
}

#[test]
fn sessions_that_one_blocks_without_a_lock_are_one_case_as_well() {
    let blocked = |id: &str, owner: &str, waited_ms: u64| {
        let mut row = waiter(id, Some(session(owner)), waited_ms);
        row.waiting_on_lock = None;
        row
    };
    let rows =
        |waited_ms| vec![blocked("60", "51", waited_ms), blocked("61", "51", 40_000), blocked("62", "52", 40_000)];
    let first = observe(&frame(1, rows(50_000), true), None);
    let key = |episode: &DiagnosticEpisode| episode.signal.activity_key().unwrap().session.id.clone();
    let mut opened: Vec<_> = first.checkpoint.episodes.iter().map(key).collect();
    opened.sort();
    assert_eq!(opened, ["60", "62"]);
    let next = observe(&frame(2, rows(35_000), true), Some(&first.checkpoint));
    assert_eq!(next.checkpoint.episodes.len(), 2, "the one that opened the case keeps it");
}

/// A poll without an answer about the locks doesn't say who waits for whom, and nothing else shows that they belong
/// together. A few waiters then stay a case each, and none is lost.
#[test]
fn a_few_waiters_of_whom_a_poll_knows_nothing_more_are_a_case_each() {
    let engines: [(EngineId, u16, &str); 3] = [
        (POSTGRES, 5432, "2020-01-01T11:50:00.000001Z"),
        (YUGABYTE, 5433, "2020-01-01T11:50:00.000001Z"),
        (MYSQL, 3306, "17"),
    ];
    for (engine, port, generation) in engines {
        let rows = |ids: &[&str]| -> Vec<_> {
            let row = |id: &&str| {
                let mut row = waiter(id, None, 1_000);
                row.key.session.generation = generation.into();
                row.key.request.as_mut().unwrap().generation = generation.into();
                row.blocking_status = ActivityBlockingStatus::Unknown;
                row
            };
            ids.iter().map(row).collect()
        };
        let first = observe(&frame_for(1, rows(&["60", "61"]), true, engine.clone(), port), None);
        assert_eq!(first.checkpoint.episodes.len(), 2, "{engine:?}");
        assert!(first.checkpoint.episodes.iter().all(|episode| head(episode).is_none()));
        assert_eq!(first.focuses.len(), 2, "each still asks who blocks it");
        let next = observe(&frame_for(2, rows(&["61"]), true, engine.clone(), port), Some(&first.checkpoint));
        assert_eq!(only(&next.checkpoint.episodes).signal.activity_key().unwrap().session.id, "61");
        let ended = next.revisions.iter().find(|revision| revision.episode.lifecycle == DiagnosticLifecycle::Resolved);
        let ended = &ended.unwrap().episode;
        assert_eq!(ended.signal.activity_key().unwrap().session.id, "60");
        assert_eq!(ended.issue, Some(DiagnosticAnalysisIssue::NativeContextGone), "nothing is left to ask about");
    }
}

fn of_mysql(mut row: ActivityObservation) -> ActivityObservation {
    row.key.session.generation = "17".into();
    if let Some(request) = &mut row.key.request {
        request.generation = "17".into();
    }
    for owner in row.wait.iter_mut().flat_map(|wait| &mut wait.owners) {
        if let ActivityWaitOwner::Session { generation, .. } = owner {
            *generation = Some("17".into());
        }
    }
    row
}

fn polled(minute: u64, rows: Vec<ActivityObservation>) -> Poll {
    frame_for(minute, rows.into_iter().map(of_mysql).collect(), true, MYSQL, 3306)
}

fn known_holder(episode: &DiagnosticEpisode) -> Option<&ActivityWaitOwner> {
    episode.queue.as_ref()?.head.as_ref().map(|head| &head.owner)
}

/// Three requests, each found by another poll. None of the three polls knows for whom they wait.
fn three_that_name_nobody() -> DiagnosticObservationUpdate {
    let nobody_known = |id: &&str| {
        let mut row = waiter(id, None, 1_000);
        row.blocking_status = ActivityBlockingStatus::Unknown;
        row
    };
    let rows = |ids: &[&str]| ids.iter().map(nobody_known).collect();
    let first = observe(&polled(1, rows(&["60"])), None);
    let second = observe(&polled(2, rows(&["60", "61"])), Some(&first.checkpoint));
    let third = observe(&polled(3, rows(&["60", "61", "62"])), Some(&second.checkpoint));
    assert_eq!(third.checkpoint.episodes.len(), 3);
    third
}

fn opened_with<'e>(id: &str, update: &'e DiagnosticObservationUpdate) -> &'e DiagnosticEpisode {
    let mut all = update.revisions.iter().map(|one| &one.episode).chain(&update.checkpoint.episodes);
    all.find(|one| one.signal.activity_key().unwrap().session.id == id).unwrap()
}

fn ended_in(episode: &DiagnosticEpisode, case: &DiagnosticEpisode) {
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Resolved);
    let Some(CaseLink { id, first_seen_at, known_by: KnownBy::Name }) = &episode.goes_on_in else {
        panic!("where it goes on")
    };
    assert_eq!((id, first_seen_at), (&case.id, &case.first_seen_at));
}

#[test]
fn incidents_that_turn_out_to_have_one_holder_go_on_in_the_oldest_one() {
    let nameless = three_that_name_nobody();
    let queue: Vec<_> = (60..80).map(|id| behind(&id.to_string(), "51")).chain([idle("51", "9001")]).collect();
    let named = observe(&polled(4, queue.clone()), Some(&nameless.checkpoint));
    let case = only(&named.checkpoint.episodes);
    assert_eq!(case.id, opened_with("60", &nameless).id);
    assert_eq!(named.revisions.len(), 3);
    ended_in(opened_with("61", &named), case);
    ended_in(opened_with("62", &named), case);
    let holder = ActivityWaitOwner::Session { id: "51".into(), generation: Some("17".into()) };
    assert_eq!(known_holder(case), Some(&holder));
    let next = observe(&polled(5, queue), Some(&named.checkpoint));
    assert_eq!((next.checkpoint.episodes.len(), &only(&next.checkpoint.episodes).id), (1, &case.id));
}

/// No poll knew for whom the oldest one waited, and now it's gone. So nothing shows that it waited for this holder too. Its
/// incident ends and points to no other, and the oldest of those who still wait goes on.
#[test]
fn an_incident_whose_only_request_is_gone_is_not_joined_to_a_queue_that_a_later_poll_names() {
    let nameless = three_that_name_nobody();
    let queue = (61..80).map(|id| behind(&id.to_string(), "51")).chain([idle("51", "9001")]).collect();
    let named = observe(&polled(4, queue), Some(&nameless.checkpoint));
    let case = only(&named.checkpoint.episodes);
    assert_eq!(case.id, opened_with("61", &nameless).id);
    ended_in(opened_with("62", &named), case);
    let gone = opened_with("60", &named);
    assert_eq!((&gone.id, gone.lifecycle), (&opened_with("60", &nameless).id, DiagnosticLifecycle::Resolved));
    assert!(gone.goes_on_in.is_none(), "{:?}", gone.goes_on_in);
    assert_eq!(gone.issue, Some(DiagnosticAnalysisIssue::NativeContextGone), "nothing is left to ask about");
}

/// More wait for a row than the poll may ask about, and it has no text that names them either.
fn only_counted(row: ActivityObservation, at_least: u32) -> ActivityObservation {
    let mut row = of_mysql(row);
    (row.wait, row.waiting_on_lock) = (None, None);
    row.blocking_status = ActivityBlockingStatus::Unknown;
    let waiters = CountedWaiters { at_least, longest_ms: None };
    let unnamed = UnnamedWaiters { waiters, holder: UnknownWaitOwner::LongQueue };
    row.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: SessionLifecycle::Running,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(SessionNativeContext::Mysql(MysqlSessionContext {
            default_database: None,
            request_schema: None,
            thread_type: None,
            thread_name: None,
            last_statement_ms: None,
            unseen_owners: Default::default(),
            unnamed_waiters: Some(unnamed),
            waiters: None,
        }))),
    }));
    row
}

#[test]
fn a_queue_that_was_only_counted_goes_on_with_its_names_as_the_same_incident() {
    let first = observe(&polled(1, vec![only_counted(actor(), 250)]), None);
    assert_eq!(first.checkpoint.episodes, [], "one poll alone opens nothing");
    let second = observe(&polled(2, vec![only_counted(actor(), 260)]), Some(&first.checkpoint));
    let counted = only(&second.checkpoint.episodes);
    assert!(head(counted).is_none() && known_holder(counted).is_none());
    let queue: Vec<_> = (60..200).map(|id| behind(&id.to_string(), "51")).chain([idle("51", "9001")]).collect();
    let named = observe(&polled(3, queue), Some(&second.checkpoint));
    let case = only(&named.checkpoint.episodes);
    assert_eq!((&case.id, case.lifecycle), (&counted.id, DiagnosticLifecycle::Active));
    assert!(matches!(known_holder(case), Some(ActivityWaitOwner::Session { id, .. }) if id == "51"));
    // It passes the limit once more, and somebody else stands for them.
    let mut other = actor();
    other.key.session.id = "300".into();
    let again = observe(&polled(4, vec![only_counted(other, 300)]), Some(&named.checkpoint));
    assert_eq!(only(&again.checkpoint.episodes).id, case.id);
    let over = observe(&polled(5, vec![]), Some(&again.checkpoint));
    assert_eq!(over.checkpoint.episodes, []);
}

/// The read stopped at its limit. The server had 700 sessions and counted them before that.
fn cut_off(rows: Vec<ActivityObservation>, counted: CountedSessions) -> Poll {
    stopped_at_its_limit(frame(3, rows, false), counted)
}

type Poll = (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>);

fn stopped_at_its_limit(mut poll: Poll, counted: CountedSessions) -> Poll {
    let SourceObservation::Activity { snapshot, .. } = &mut poll.0.observation else { panic!("a poll") };
    (snapshot.native_rows, snapshot.counted) = (700, counted);
    snapshot.coverage.stopped = Some(CollectionStop::RowLimit);
    assert!(snapshot.is_valid());
    poll
}

#[test]
fn a_poll_that_stopped_at_its_limit_ends_a_case_if_it_has_everybody_who_could_keep_it_open() {
    use DiagnosticLifecycle::{Active, Resolved, Uncertain};
    let after = |opened: ActivityObservation, rows: Vec<ActivityObservation>, counted: CountedSessions| {
        // It takes two polls to see that a request runs for long and doesn't pause.
        let listed = vec![opened, idle("51", "9001")];
        let met = observe(&frame(1, listed.clone(), true), None);
        let first = observe(&frame(2, listed, true), Some(&met.checkpoint));
        let next = observe(&cut_off(rows, counted), Some(&first.checkpoint));
        let id = &only(&first.checkpoint.episodes).id;
        next.revisions.iter().find(|revision| revision.episode.id == *id).unwrap().episode.lifecycle
    };
    let nobody = CountedSessions::default();
    let waiting = |all: u32| CountedSessions { waiting: Some(all), ..nobody };
    let for_locks = |all: u32| CountedSessions { waiting_for_lock: Some(all), ..nobody };
    let of_lock_wait = |rows, counted| after(behind("60", "51"), rows, counted);
    let committed = || vec![idle("52", "9002")];
    for all_listed in [waiting(0), for_locks(0)] {
        assert_eq!(of_lock_wait(committed(), all_listed), Resolved, "{all_listed:?}");
    }
    for one_missing in [waiting(1), for_locks(1), nobody] {
        assert_eq!(of_lock_wait(committed(), one_missing), Uncertain, "{one_missing:?}");
    }
    assert_eq!(of_lock_wait(vec![waiter("61", unnamed(), 10)], waiting(1)), Uncertain, "it may wait for session 51");
    assert_eq!(of_lock_wait(vec![behind("61", "51"), idle("51", "9001")], waiting(1)), Active);

    let mut long = actor();
    long.key.session.id = "60".into();
    long.wait = None;
    long.elapsed_ms = Some(Counter::new(3_600_000));
    let running = |all: u32| CountedSessions { running: Some(all), ..nobody };
    let of_long_request = |counted| after(long.clone(), committed(), counted);
    assert_eq!(of_long_request(running(0)), Resolved);
    assert_eq!(of_long_request(running(1)), Uncertain);
    assert_eq!(of_long_request(waiting(0)), Uncertain, "it can run on without a wait");

    let of_page = |counted| {
        let first = observe(&frame(1, vec![actor()], true), None);
        let quiet = after_fifteen_quiet_minutes(&first.checkpoint);
        only(&[observe(&cut_off(committed(), counted), Some(&quiet)).revisions[0].episode.clone()]).lifecycle
    };
    assert_eq!((of_page(waiting(0)), of_page(waiting(1))), (Resolved, Uncertain));
    assert_eq!(of_page(for_locks(0)), Uncertain, "nobody waits for a page in a wait for a lock");
}

/// A session of an engine whose server counts everybody who waits for it, on all nodes.
fn counted(mut row: ActivityObservation, at_least: u32, longest_ms: u64) -> ActivityObservation {
    let generation = "2020-01-01T11:50:00.000001Z";
    row.key.session.generation = generation.into();
    row.key.transaction = None;
    if let Some(request) = &mut row.key.request {
        *request = NativeActivityIdentity { id: "statement".into(), generation: generation.into() };
    }
    let longest_ms = (at_least > 0).then(|| Counter::new(longest_ms));
    row.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: BackendSample::lifecycle(row.idle),
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(SessionNativeContext::Postgres(BackendSample {
            backend_type: Some("client backend".into()),
            transaction: row.idle.then(|| "9001".into()),
            waiters: Some(CountedWaiters { at_least, longest_ms }),
            ..Default::default()
        }))),
    }));
    row
}

#[test]
fn a_session_that_others_wait_for_is_an_incident_although_nobody_names_them() {
    let of = |minute: u64, rows: Vec<ActivityObservation>, before: Option<&DiagnosticCheckpoint>| {
        observe(&frame_for(minute, rows, true, YUGABYTE, 5433), before)
    };
    let first = of(1, vec![counted(idle("51", ""), 14, 40_000), counted(idle("52", ""), 0, 0)], None);
    let opened = only(&first.checkpoint.episodes);
    let generation = "2020-01-01T11:50:00.000001Z";
    let owner = |id: &str| ActivityWaitOwner::Session { id: id.into(), generation: Some(generation.into()) };
    assert_eq!(head(opened), Some((&owner("51"), Some("9001"))));
    let key = opened.signal.activity_key().unwrap();
    assert_eq!((key.session.id.as_str(), &key.request), ("51", &None), "it stands for those who wait");
    assert!(first.focuses.is_empty(), "there is no request to ask about");
    let saved = serde_json::to_string(&first.checkpoint).unwrap();
    assert_eq!(serde_json::from_str::<DiagnosticCheckpoint>(&saved).unwrap(), first.checkpoint);

    let still = of(2, vec![counted(idle("51", ""), 14, 100_000)], Some(&first.checkpoint));
    let unnamed = only(&still.checkpoint.episodes);
    assert_eq!((unnamed.analysis, &unnamed.issue), (opened.analysis, &opened.issue), "the incident goes on saying why");
    assert!(unnamed.issue.is_some() && still.focuses.is_empty());

    // Somebody who waits is named now. That is the same incident, and there is somebody to ask about.
    let named = counted(waiter("60", Some(owner("51")), 5_000), 0, 0);
    let next = of(2, vec![counted(idle("51", ""), 14, 100_000), named], Some(&first.checkpoint));
    let case = only(&next.checkpoint.episodes);
    assert_eq!((&case.id, case.lifecycle), (&opened.id, DiagnosticLifecycle::Active));
    let [(_, DiagnosticFocus::Blocking { focus, .. })] = next.focuses.as_slice() else {
        panic!("one question, not {:#?}", next.focuses)
    };
    assert_eq!(focus.original.key.session.id, "60");

    let over = of(3, vec![counted(idle("51", ""), 0, 0)], Some(&next.checkpoint));
    let ended = over.revisions.iter().find(|revision| revision.episode.id == opened.id).unwrap();
    assert_eq!(ended.episode.lifecycle, DiagnosticLifecycle::Resolved);
    let short = of(1, vec![counted(idle("51", ""), 1, 999)], None);
    assert!(short.checkpoint.episodes.is_empty(), "nobody has waited for a second");
}

/// Who runs nothing and has no transaction open holds no lock that others wait for. So the poll only needs everybody
/// else.
#[test]
fn nobody_waits_any_more_for_a_session_that_is_gone_from_a_poll_with_everybody_who_can_hold_a_lock() {
    use DiagnosticLifecycle::{Resolved, Uncertain};
    let poll = |minute, rows, complete| frame_for(minute, rows, complete, YUGABYTE, 5433);
    let first = observe(&poll(1, vec![counted(idle("51", ""), 14, 40_000)], true), None);
    let id = &only(&first.checkpoint.episodes).id;
    let after = |running, idle_in_transaction| {
        let all = CountedSessions { waiting: Some(0), running, idle_in_transaction, ..CountedSessions::default() };
        let rows = vec![counted(idle("52", ""), 0, 0)];
        let next = observe(&stopped_at_its_limit(poll(3, rows, false), all), Some(&first.checkpoint));
        next.revisions.iter().find(|revision| revision.episode.id == *id).unwrap().episode.lifecycle
    };
    assert_eq!(after(Some(0), Some(1)), Resolved);
    assert_eq!(after(Some(0), Some(2)), Uncertain, "the poll left out one with a transaction open");
    assert_eq!(after(Some(1), Some(1)), Uncertain, "or one that runs something");
    assert_eq!(after(None, Some(1)), Uncertain, "nobody counted them");
}

/// The poll has the requests of one node. Those that wait on the others are only in the count of the session.
#[test]
fn an_incident_goes_on_while_somebody_waits_on_another_node_for_a_session_that_the_poll_left_out() {
    use DiagnosticLifecycle::{Active, Resolved, Uncertain};
    let poll = |minute, rows, complete| {
        from_changed_source(frame_for(minute, rows, complete, YUGABYTE, 5433), |source| {
            let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!("a poll") };
            snapshot.scope = MeasurementScope::Node;
        })
    };
    let holder = |waiters| counted(idle("51", ""), waiters, 40_000);
    let named = counted(
        waiter(
            "60",
            Some(ActivityWaitOwner::Session {
                id: "51".into(),
                generation: Some("2020-01-01T11:50:00.000001Z".into()),
            }),
            5_000,
        ),
        0,
        0,
    );
    // The first poll sees somebody of its own node, or only the count.
    for rows in [vec![holder(14)], vec![holder(14), named]] {
        let first = observe(&poll(1, rows, true), None);
        let id = &only(&first.checkpoint.episodes).id;
        let after = |poll: Poll, before: &DiagnosticCheckpoint| {
            let next = observe(&poll, Some(before));
            let case = next.revisions.iter().find(|revision| revision.episode.id == *id);
            (case.map(|revision| revision.episode.lifecycle), next.checkpoint)
        };
        let all = CountedSessions {
            waiting: Some(0),
            running: Some(0),
            idle_in_transaction: Some(2),
            ..CountedSessions::default()
        };
        let other = || vec![counted(idle("52", ""), 0, 0)];
        let (left_out, before) = after(stopped_at_its_limit(poll(3, other(), false), all), &first.checkpoint);
        assert_eq!(left_out, Some(Uncertain));
        let (again, before) = after(poll(4, vec![holder(14)], true), &before);
        assert_eq!((again, &only(&before.episodes).id), (Some(Active), id), "it was the same incident all the time");
        assert_eq!(after(poll(5, vec![holder(0)], true), &before).0, Some(Resolved));

        // Another node didn't answer, so the server counted for nobody.
        let mut uncounted = holder(0);
        let Some(SessionNativeContext::Postgres(sample)) =
            uncounted.session_context.as_mut().and_then(|context| context.native.as_deref_mut())
        else {
            panic!("a session of this engine")
        };
        sample.waiters = None;
        assert_eq!(after(poll(3, vec![uncounted], true), &first.checkpoint).0, Some(Uncertain));
    }
}

/// The samples of the session history show the same waits, and they open no incident of their own for these.
#[test]
fn a_poll_remembers_whose_wait_already_has_an_incident() {
    let owner =
        || ActivityWaitOwner::Session { id: "51".into(), generation: Some("2020-01-01T11:50:00.000001Z".into()) };
    let unclear = |id: &str| {
        let mut row = counted(waiter(id, None, 5_000), 0, 0);
        (row.waiting_on_lock, row.blocking_status) = (None, ActivityBlockingStatus::Unknown);
        row
    };
    let of = |minute: u64, waited_ms: u64, before: Option<&DiagnosticCheckpoint>| {
        let named = counted(waiter("60", Some(owner()), waited_ms), 0, 0);
        let rows = vec![counted(idle("51", ""), 2, waited_ms), named, unclear("61")];
        observe(&frame_for(minute, rows, true, YUGABYTE, 5433), before)
    };
    let first = of(1, 5_000, None);
    let case = only(&first.checkpoint.episodes);
    let spoken = |update: &DiagnosticObservationUpdate| {
        let known = update.checkpoint.watches.of(&SourcePartition::Target).unwrap().spoken_for.iter();
        known.map(|one| (one.request.session.id.clone(), one.case.clone())).collect::<Vec<_>>()
    };
    let link = |known_by| CaseLink { id: case.id.clone(), first_seen_at: case.first_seen_at.clone(), known_by };
    assert_eq!(spoken(&first), [("60".to_owned(), link(KnownBy::Name)), ("61".to_owned(), link(KnownBy::Count))]);
    assert_eq!(spoken(&of(2, 65_000, Some(&first.checkpoint))), spoken(&first), "the incident goes on");
    let saved = serde_json::to_string(&first.checkpoint).unwrap();
    assert_eq!(serde_json::from_str::<DiagnosticCheckpoint>(&saved).unwrap(), first.checkpoint);

    let short = of(1, 999, None);
    assert!(short.checkpoint.episodes.is_empty() && spoken(&short).is_empty(), "nothing speaks for a short wait");
}

#[test]
fn only_the_session_that_the_others_wait_for_can_stand_for_them() {
    let key = |id: &str| idle(id, "9001").key;
    let signal = |key: ActivityKey, head: Option<&str>| DiagnosticSignal::LockWait {
        key,
        head: head.map(|id| WaitHead { owner: session(id), transaction: Some("9001".into()) }),
    };
    let request = || behind("60", "51").key;
    assert!(signal(key("51"), Some("51")).is_valid());
    assert!(!signal(key("52"), Some("51")).is_valid() && !signal(key("51"), None).is_valid());
    assert!(signal(request(), Some("51")).is_valid() && signal(request(), None).is_valid());
    let shown = |key: &ActivityKey| signal(request(), Some("51")).can_be_shown_by(key);
    assert!(shown(&key("51")) && shown(&behind("61", "51").key) && !shown(&key("52")));
}

/// A login with rights in one database sees that database whole. Of a session in another one it only learns the number.
#[test]
fn a_case_behind_a_session_out_of_sight_goes_on_until_nobody_waits_there_who_did_before() {
    let hidden = |id: &str, waited_ms: u64| {
        waiter(id, Some(ActivityWaitOwner::Session { id: "77".into(), generation: None }), waited_ms)
    };
    let first = observe(&frame(1, vec![hidden("60", 1_000), hidden("61", 900)], true), None);
    let opened = only(&first.checkpoint.episodes);
    let number = ActivityWaitOwner::Session { id: "77".into(), generation: None };
    assert_eq!(
        (head(opened), opened.signal.activity_key().unwrap().session.id.as_str()),
        (Some((&number, None)), "60")
    );
    let after = |rows: Vec<ActivityObservation>, complete: bool| {
        let next = observe(&frame(2, rows, complete), Some(&first.checkpoint));
        next.revisions.iter().find(|revision| revision.episode.id == opened.id).unwrap().episode.lifecycle
    };
    use DiagnosticLifecycle::{Active, Resolved, Uncertain};
    let mut runs_on = waiter("60", None, 10);
    (runs_on.waiting_on_lock, runs_on.wait) = (None, None);
    assert_eq!(after(vec![hidden("60", 61_000)], true), Active);
    assert_eq!(after(vec![runs_on.clone(), hidden("61", 60_900)], true), Active, "the other one still waits");
    assert_eq!(after(vec![runs_on.clone()], true), Resolved, "the request can go on as long as it doesn't wait");
    assert_eq!(after(vec![], true), Resolved);
    assert_eq!(after(vec![runs_on.clone()], false), Uncertain);
    runs_on.blocking_status = ActivityBlockingStatus::Unknown;
    assert_eq!(after(vec![runs_on], true), Uncertain, "the poll doesn't know whether it waits");
}

/// The first blocker is gone, and the next login got its number. Those who wait now began after the last poll.
#[test]
fn another_session_that_gets_the_number_of_the_first_one_is_another_case() {
    let number = || Some(ActivityWaitOwner::Session { id: "77".into(), generation: None });
    let first = observe(&frame(1, vec![waiter("60", number(), 1_000)], true), None);
    let opened = only(&first.checkpoint.episodes);
    let second = frame(2, vec![waiter("61", number(), 20_000), waiter("62", number(), 19_000)], true);
    let next = observe(&second, Some(&first.checkpoint));
    let [ended, other] = next.revisions.as_slice() else { panic!("one ends and one begins") };
    let (ended, other) = if ended.episode.id == opened.id { (ended, other) } else { (other, ended) };
    assert_eq!((&ended.episode.id, ended.episode.lifecycle), (&opened.id, DiagnosticLifecycle::Resolved));
    assert_eq!((head(&other.episode), other.episode.lifecycle), (head(opened), DiagnosticLifecycle::Active));
    assert_ne!(other.episode.id, opened.id);
    let (source, input, rows) = &second;
    let frame = ActivityFrameEvidence::from_capture(source, input, rows.iter().map(|(at, row)| (at, row))).unwrap();
    let proof = ended.episode.recovery.as_ref().unwrap();
    assert!(ended.episode.accepts_activity_recovery(proof, &frame), "whoever stores it comes to the same result");
}

#[test]
fn a_question_that_nobody_asked_yet_outlives_the_wait_if_the_server_remembers_the_statement() {
    let opened = |row: ActivityObservation| observe(&frame(1, vec![row, idle("51", "9001")], true), None);
    let mut named = behind("60", "51");
    let login = named.key.session.generation.clone();
    native_session_context(&mut named, "Running", &login);
    let first = opened(named);
    let over = observe(&frame(2, vec![], true), Some(&first.checkpoint));
    let case = only(&over.checkpoint.episodes);
    assert_eq!((case.lifecycle, case.issue.as_ref()), (DiagnosticLifecycle::Resolved, None));
    assert!(case.needs_question(&first.focuses[0].1));

    // The question was asked and brought nothing. Nobody asks again.
    let mut asked = first.checkpoint.clone();
    asked.episodes[0].analysis = DiagnosticAnalysisStatus::Partial;
    asked.episodes[0].issue = Some(DiagnosticAnalysisIssue::NativeContextGone);
    let forgotten = opened(behind("60", "51"));
    for checkpoint in [&asked, &forgotten.checkpoint] {
        let over = observe(&frame(2, vec![], true), Some(checkpoint));
        assert!(over.checkpoint.episodes.is_empty());
        let [ended] = over.revisions.as_slice() else { panic!("one revision") };
        assert_eq!(ended.episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    }
}

/// The read for the first incident brought back the text. The next one with the same statement has it when it opens.
#[test]
fn a_new_case_with_a_known_statement_says_which_read_has_its_text() {
    let ran = |id: &str, owner: &str, hash: &str| {
        let mut row = behind(id, owner);
        row.query_hash = Some(hash.into());
        row
    };
    let first = observe(&frame(1, vec![ran("60", "51", "AB12"), idle("51", "9001")], true), None);
    assert_eq!(only(&first.checkpoint.episodes).earlier_texts, None);
    let [(_, DiagnosticFocus::Blocking { focus, .. })] = first.focuses.as_slice() else { panic!("one question") };
    let answer = ChainAnswer {
        statement: DefinitionPayload::from_redacted_text("UPDATE orders SET paid = ?".into()),
        ..ChainAnswer::about(&ChainMember::of(&focus.original))
    };
    let (_, result, _) = crate::telemetry::blocking_fixture(true);
    let chain = ChainAnswers { answers: vec![answer], ..Default::default() };
    let result = ActivityBlockingFocusResult { focus: focus.as_ref().clone(), chain, ..result };
    let (mut before, mut capture) = (first.checkpoint.clone(), first.checkpoint.input.clone());
    capture.capture.observation_id = "texts".into();
    let watch = before.watches.of_mut(&SourcePartition::Target).unwrap();
    let read_at = watch.at.as_str().to_owned();
    let read = result.read(Vec::new(), &read_at, &capture);
    remember_texts(&read, watch).unwrap();
    for (hash, known) in [("AB12", Some(&capture)), ("CD34", None)] {
        let next = observe(&frame(2, vec![ran("70", "52", hash), idle("52", "9002")], true), Some(&before));
        assert_eq!(only(&next.checkpoint.episodes).earlier_texts.as_ref(), known);
        let mut kept = Vec::new();
        let keep = |id: &str| {
            kept.push(id.to_owned());
            Ok(())
        };
        next.checkpoint.visit_episode_captures(keep).unwrap();
        assert!(kept.iter().any(|id| id == "texts"), "the case after this one can need it");
    }
}

/// The cases of session 70, which has run for three days.
fn long_running(update: &DiagnosticObservationUpdate) -> Vec<(&str, DiagnosticLifecycle)> {
    update.checkpoint.episodes.iter().map(|episode| (episode.id.as_str(), episode.lifecycle)).collect()
}

/// What the server says about session 70 at that minute.
pub(super) fn job(minute: u64, pauses: bool) -> ActivityObservation {
    let mut row = actor();
    row.key.session.id = "70".into();
    row.elapsed_ms = Some(Counter::new(3 * 86_400_000 + minute * 60_000));
    row.wait = pauses.then(|| ActivityWait {
        class: Some(culprit_protocol::activity::ActivityWaitClass::OwnPause),
        identified_resources: vec![],
        native_type: Some("made-up pause".into()),
        elapsed_ms: Some(Counter::new(3_000)),
        owners: vec![],
        resources: None,
    });
    row
}

#[test]
fn a_job_that_pauses_between_its_rounds_opens_no_case_until_it_works_for_five_minutes_without_a_pause() {
    let mut last = observe(&frame(1, vec![job(1, true)], true), None);
    for (minute, pauses) in [(2, false), (3, true), (4, false), (5, false), (6, false), (7, false), (8, false)] {
        assert_eq!(long_running(&last), [], "before minute {minute}");
        last = observe(&frame(minute, vec![job(minute, pauses)], true), Some(&last.checkpoint));
    }
    assert_eq!(long_running(&last), []);
    let opened = observe(&frame(9, vec![job(9, false)], true), Some(&last.checkpoint));
    let [(id, DiagnosticLifecycle::Active)] = long_running(&opened)[..] else { panic!("at work since minute 4") };
    let paused = observe(&frame(10, vec![job(10, true)], true), Some(&opened.checkpoint));
    assert_eq!(long_running(&paused), [(id, DiagnosticLifecycle::Active)], "one case for the whole run");
}

#[test]
fn after_a_start_a_second_poll_decides_whether_a_request_pauses_or_runs_for_long() {
    let met = observe(&frame(1, vec![job(1, false)], true), None);
    assert_eq!(long_running(&met), [], "it may be a job that pauses");
    let paused = observe(&frame(2, vec![job(2, true)], true), Some(&met.checkpoint));
    assert_eq!(long_running(&paused), []);

    let second = frame(2, vec![job(2, false)], true);
    let opened = observe(&second, Some(&met.checkpoint));
    let [episode] = &opened.checkpoint.episodes[..] else { panic!("one case") };
    assert_eq!(episode.first, second.2[0].0, "the case shows the row of this poll");
    assert_eq!(second.2[0].1.elapsed_ms, Some(Counter::new(3 * 86_400_000 + 120_000)), "with the time of the server");
    let third = observe(&frame(3, vec![job(3, false)], true), Some(&opened.checkpoint));
    assert_eq!(long_running(&third), long_running(&opened), "one case for the whole run");
}

#[test]
fn a_long_request_that_has_waited_for_long_opens_its_case_at_the_first_poll() {
    let mut row = behind("70", "51");
    row.elapsed_ms = job(1, false).elapsed_ms;
    let first = observe(&frame(1, vec![row, idle("51", "9001")], true), None);
    let case = only(&first.checkpoint.episodes);
    assert!(matches!(case.signal, DiagnosticSignal::LockWait { .. }), "only a long run needs a second poll");
}

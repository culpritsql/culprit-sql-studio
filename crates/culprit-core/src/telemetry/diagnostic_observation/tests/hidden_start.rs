//! A login without the right server role doesn't see when its server was started, for example in an elastic pool of Azure
//! SQL Database. Its polls open, continue and end the same incidents as any other, and each incident says what stays open.
use super::{
    ActivityObservation, CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEpisode,
    DiagnosticEvidenceRef, DiagnosticLifecycle, DiagnosticObservationUpdate, DiagnosticRecoveryProof, DiagnosticSignal,
    SourceObservation, actor, after_fifteen_quiet_minutes, frame_at, from_changed_source,
    partitions::partition,
    waits::{idle, session, waiter},
};
use culprit_model::{Counter, StateSourceCoverage, UnplacedAnswer, UtcInstant, coverage::HiddenStart};
use culprit_portable_roster::engine_ids::MSSQL;
use culprit_protocol::ActivityWaitOwner;

const ROLE: &str = "##MS_ServerStateReader##";

/// What a poll says about the run of its server. The times are minutes of the same hour.
#[derive(Clone, Copy, Debug)]
enum Run {
    /// This run, which was started then.
    Started(&'static str, u64),
    /// The server hides the start. One of its sessions has been there since then.
    HiddenSince(u64),
    Hidden,
    /// The read stopped before it knew the start.
    NotRead,
}
use Run::{Hidden, HiddenSince, NotRead, Started};

type Frame = (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>);

fn minute(minute: u64) -> UtcInstant {
    UtcInstant::parse(&format!("2020-01-01T00:{minute:02}:00Z")).unwrap()
}
fn answer() -> UnplacedAnswer {
    UnplacedAnswer::new("sqlserver_start_time", Some("Standard")).needs(ROLE)
}

fn poll_of(member: &str, at: u64, run: Run, rows: Vec<ActivityObservation>) -> Frame {
    let frame = frame_at(at, at, rows, true, MSSQL, 1433);
    from_changed_source(frame, |source| {
        let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!("a poll") };
        let epoch = if let Started(name, _) = run { Some(name) } else { None };
        (snapshot.epoch, snapshot.database_writable) = (epoch.map(str::to_owned), Some(true));
        source.partition = partition(Some(member), epoch);
        let hidden = |ran_since: Option<u64>| Some(HiddenStart { answer: answer(), ran_since: ran_since.map(minute) });
        let coverage = snapshot.coverage.clone();
        snapshot.coverage = match run {
            Started(_, started) => coverage.with_server_start(Some(minute(started))),
            HiddenSince(since) => coverage.with_hidden_start(hidden(Some(since))),
            Hidden => coverage.with_hidden_start(hidden(None)),
            NotRead => StateSourceCoverage::observed(coverage.source, coverage.records, false),
        };
    })
}
fn poll(at: u64, run: Run, rows: Vec<ActivityObservation>) -> Frame {
    poll_of("member-a", at, run, rows)
}
/// Each incident of these polls can take the next step.
fn observe(poll: &Frame, before: Option<&DiagnosticCheckpoint>) -> DiagnosticObservationUpdate {
    let update = super::observe(poll, before);
    assert!(update.refusals.is_empty(), "{:#?}", update.refusals);
    update
}
#[track_caller]
fn only(update: &DiagnosticObservationUpdate) -> &DiagnosticEpisode {
    let [episode] = update.checkpoint.episodes.as_slice() else {
        panic!("one incident, not {:#?}", update.checkpoint.episodes)
    };
    episode
}
#[track_caller]
fn gap(episode: &DiagnosticEpisode) -> Option<(UtcInstant, UtcInstant)> {
    let run = episode.hidden_run.as_ref().unwrap_or_else(|| panic!("a server that hides its start: {episode:#?}"));
    assert_eq!(run.answer, answer(), "it names the right that shows it");
    run.gap.clone().map(|gap| (gap.from, gap.until))
}

/// Somebody waits for a lock, and the session that has it is in the list or it isn't.
fn blocked(by: ActivityWaitOwner, waited_minutes: u64) -> Vec<ActivityObservation> {
    vec![waiter("60", Some(by), waited_minutes * 60_000 + 30_000)]
}
/// A request that runs for so many minutes and waits for nothing.
fn long(minutes: u64) -> Vec<ActivityObservation> {
    let mut row = actor();
    (row.wait, row.elapsed_ms) = (None, Some(Counter::new(minutes * 60_000)));
    vec![row]
}

/// Five polls: three with the trouble and two without, a quarter of an hour apart.
fn play(run: impl Fn(u64) -> Run, rows: impl Fn(u64) -> Vec<ActivityObservation>) -> Vec<DiagnosticObservationUpdate> {
    let mut before: Option<DiagnosticCheckpoint> = None;
    let mut updates = Vec::new();
    for at in 1..=5 {
        let update = observe(&poll(at, run(at), if at <= 3 { rows(at) } else { vec![] }), before.as_ref());
        before =
            Some(if at == 4 { after_fifteen_quiet_minutes(&update.checkpoint) } else { update.checkpoint.clone() });
        updates.push(update);
    }
    updates
}

#[test]
fn each_kind_of_incident_opens_goes_on_and_ends_as_it_does_with_the_start() {
    type Rows = fn(u64) -> Vec<ActivityObservation>;
    type Kind = (&'static str, Rows, fn(&DiagnosticSignal) -> bool);
    let page: Rows = |_| vec![actor()];
    let named: Rows = |at| blocked(session("70"), at);
    let number: Rows = |at| blocked(ActivityWaitOwner::Session { id: "77".into(), generation: None }, at);
    let slow: Rows = |at| long(40 + at);
    let kinds: [Kind; 4] = [
        ("page", page, |signal| matches!(signal, DiagnosticSignal::Engine(_))),
        ("blocker", named, |signal| matches!(signal, DiagnosticSignal::LockWait { .. })),
        ("number", number, |signal| matches!(signal, DiagnosticSignal::LockWait { .. })),
        ("long request", slow, |signal| matches!(signal, DiagnosticSignal::Activity { .. })),
    ];
    for (name, rows, is_this_kind) in kinds {
        let told =
            |updates: &[DiagnosticObservationUpdate]| -> Vec<Vec<(DiagnosticSignal, DiagnosticLifecycle, bool)>> {
                let of = |update: &DiagnosticObservationUpdate| {
                    let revisions = update.revisions.iter().map(|revision| &revision.episode);
                    revisions.map(|one| (one.signal.clone(), one.lifecycle, one.recovery.is_some())).collect()
                };
                updates.iter().map(of).collect()
            };
        let shown = play(|_| Started("start", 0), rows);
        let hidden = play(|_| HiddenSince(0), rows);
        assert_eq!(told(&shown), told(&hidden), "{name}");

        let ids = |updates: &[DiagnosticObservationUpdate]| {
            let revisions = updates.iter().flat_map(|update| &update.revisions);
            revisions.map(|revision| revision.episode.id.clone()).collect::<std::collections::BTreeSet<_>>()
        };
        assert_eq!((ids(&shown).len(), ids(&hidden).len()), (1, 1), "{name}: one trouble is one incident");
        let revisions: Vec<_> = hidden.iter().flat_map(|update| &update.revisions).collect();
        assert!(revisions.iter().all(|revision| is_this_kind(&revision.episode.signal)), "{name}");
        assert!(revisions.iter().all(|revision| gap(&revision.episode).is_none()), "{name}: nothing is open");
        let ended = &revisions.last().unwrap().episode;
        assert_eq!(ended.lifecycle, DiagnosticLifecycle::Resolved, "{name}");
        assert!(matches!(ended.recovery, Some(DiagnosticRecoveryProof::CompleteScope { .. })), "{name}");
    }
}

/// Each poll has a connection of its own, and no older session proves that the server ran through.
#[test]
fn a_poll_that_proves_nothing_counts_as_much_as_any_other() {
    type Rows = fn(u64) -> Vec<ActivityObservation>;
    let page: Rows = |at| {
        let mut other = actor();
        other.key.session.id = (80 + at).to_string();
        vec![other]
    };
    let named: Rows = |at| blocked(session("70"), at);
    let slow: Rows = |at| long(40 + at);
    for (name, rows, gap_of_it) in
        [("page", page, Some((minute(1), minute(2)))), ("blocker", named, None), ("long request", slow, None)]
    {
        let [shown, hidden] = [play(|_| Started("start", 0), rows), play(HiddenSince, rows)];
        let told = |updates: &[DiagnosticObservationUpdate]| -> Vec<Vec<(DiagnosticSignal, DiagnosticLifecycle)>> {
            let of = |update: &DiagnosticObservationUpdate| {
                let revisions = update.revisions.iter().map(|revision| &revision.episode);
                revisions.map(|one| (one.signal.clone(), one.lifecycle)).collect()
            };
            updates.iter().map(of).collect()
        };
        assert_eq!(told(&shown), told(&hidden), "{name}");
        let last = hidden.iter().flat_map(|update| &update.revisions).last().unwrap();
        assert_eq!(last.episode.lifecycle, DiagnosticLifecycle::Resolved, "{name}");
        assert_eq!(gap(&last.episode), gap_of_it, "{name}: a session that is still there is of the same run");
    }
}

#[test]
fn whoever_stores_the_end_comes_to_the_same_result() {
    let first = observe(&poll(1, HiddenSince(0), blocked(session("70"), 1)), None);
    let last = poll(2, Hidden, vec![]);
    let ended = observe(&last, Some(&first.checkpoint));
    let ended = &ended.revisions[0].episode;
    let proof = ended.recovery.as_ref().unwrap();
    assert!(ended.matches_recovery_header(proof, &last.0, &last.1, None));
    let other_copy = poll_of("member-b", 2, Hidden, vec![]);
    assert!(!ended.matches_recovery_header(proof, &other_copy.0, &last.1, None));
}

#[test]
fn a_page_that_may_be_of_the_next_run_goes_on_and_a_session_never_does() {
    let page = observe(&poll(1, HiddenSince(0), vec![actor()]), None);
    let mut other = actor();
    (other.key.session.id, other.key.session.generation) = ("88".into(), "2020-01-01T00:02:30.0000000".into());
    let next = observe(&poll(3, HiddenSince(2), vec![other.clone()]), Some(&page.checkpoint));
    assert_eq!((&only(&next).id, gap(only(&next))), (&only(&page).id, Some((minute(1), minute(3)))));
    // The next polls prove that nothing happened since, and the open time stays the same.
    let later = observe(&poll(4, HiddenSince(2), vec![other]), Some(&next.checkpoint));
    assert_eq!((&only(&later).id, gap(only(&later))), (&only(&page).id, Some((minute(1), minute(3)))));

    // The same number belongs to another session after a restart, whether the first one was named or not. The server lists a
    // named one, and its number alone if nobody can see it.
    let later = "2020-01-01T00:02:30.0000000";
    let mut listed = idle("70", "later");
    listed.key.session.generation = later.into();
    let later_login = ActivityWaitOwner::Session { id: "70".into(), generation: Some(later.into()) };
    let number = ActivityWaitOwner::Session { id: "70".into(), generation: None };
    for (before, after, listed) in [(session("70"), later_login, Some(listed)), (number.clone(), number, None)] {
        let first = observe(&poll(1, HiddenSince(0), blocked(before, 1)), None);
        let opened = only(&first).id.clone();
        let mut waits = waiter("60", Some(after), 20_000);
        waits.key.session.generation = "2020-01-01T00:02:35.0000000".into();
        let next = observe(&poll(3, Hidden, [waits].into_iter().chain(listed).collect()), Some(&first.checkpoint));
        let revisions: Vec<_> =
            next.revisions.iter().map(|one| (one.episode.id == opened, one.episode.lifecycle)).collect();
        assert_eq!(revisions.len(), 2, "{:#?}", next.revisions);
        for one in [(true, DiagnosticLifecycle::Resolved), (false, DiagnosticLifecycle::Active)] {
            assert!(revisions.contains(&one), "{one:?} isn't in {revisions:?}");
        }
    }
}

#[test]
fn an_incident_keeps_its_id_when_the_role_is_granted_or_taken_away() {
    let known = Started("start", 0);
    for (before, after) in [(HiddenSince(0), known), (known, HiddenSince(0))] {
        for rows in [vec![actor()], blocked(session("70"), 1), long(41)] {
            let mut first = observe(&poll(1, before, rows.clone()), None);
            // A long request needs two polls.
            if first.checkpoint.episodes.is_empty() {
                first = observe(&poll(2, before, rows.clone()), Some(&first.checkpoint));
            }
            let next = observe(&poll(3, after, rows), Some(&first.checkpoint));
            assert_eq!((&only(&next).id, gap(only(&next))), (&only(&first).id, None), "{before:?} to {after:?}");
            let quiet = observe(&poll(4, before, vec![]), Some(&next.checkpoint));
            let last = observe(&poll(5, before, vec![]), Some(&after_fifteen_quiet_minutes(&quiet.checkpoint)));
            let revisions = quiet.revisions.iter().chain(&last.revisions).map(|revision| &revision.episode);
            let ended: Vec<_> = revisions.filter(|episode| episode.lifecycle.has_ended()).collect();
            let [ended] = ended.as_slice() else { panic!("{before:?} to {after:?}: one end, not {ended:#?}") };
            assert_eq!((&ended.id, ended.lifecycle), (&only(&first).id, DiagnosticLifecycle::Resolved));
        }
    }
}

/// A long request needs two polls that saw it, and one of them can be from before the change.
#[test]
fn a_poll_before_the_role_was_granted_or_taken_away_counts_for_the_one_after_it() {
    for (before, after) in [(HiddenSince(0), Started("start", 0)), (Started("start", 0), HiddenSince(0))] {
        let first = observe(&poll(1, before, long(41)), None);
        assert!(first.checkpoint.episodes.is_empty(), "one poll isn't enough");
        let second = observe(&poll(2, after, long(42)), Some(&first.checkpoint));
        assert!(only(&second).signal.is_only_slow(), "{before:?} to {after:?}");
    }
}

#[test]
fn a_restart_that_the_granted_role_shows_ends_the_incident() {
    let first = observe(&poll(1, HiddenSince(0), vec![actor()]), None);
    let next = observe(&poll(3, Started("next start", 2), vec![actor()]), Some(&first.checkpoint));
    let [one, other] = next.revisions.as_slice() else { panic!("one ends and another one begins") };
    let (ended, opened) = if one.episode.lifecycle.has_ended() { (one, other) } else { (other, one) };
    assert_eq!(ended.episode.id, only(&first).id);
    let proof = ended.episode.recovery.as_ref();
    assert!(matches!(proof, Some(DiagnosticRecoveryProof::ServerRestarted { at, .. }) if *at == minute(2)));
    assert_eq!(opened.episode.lifecycle, DiagnosticLifecycle::Active);
}

/// Its sessions can be those of the next run, so it doesn't even make the incident uncertain.
#[test]
fn a_poll_that_does_not_know_which_run_it_saw_changes_no_incident() {
    for before in [Started("start", 0), HiddenSince(0)] {
        let first = observe(&poll(1, before, blocked(session("70"), 1)), None);
        for rows in [vec![], blocked(session("70"), 2)] {
            let next = observe(&poll(2, NotRead, rows), Some(&first.checkpoint));
            assert!(next.revisions.is_empty(), "{before:?}: {:#?}", next.revisions);
            assert_eq!(only(&next), only(&first), "{before:?}");
        }
    }
}

#[test]
fn another_copy_says_nothing_about_the_incidents_of_this_one() {
    let first = observe(&poll(1, HiddenSince(0), blocked(session("70"), 1)), None);
    let other = observe(&poll_of("member-b", 2, HiddenSince(0), vec![]), Some(&first.checkpoint));
    assert_eq!(only(&other), only(&first));
}

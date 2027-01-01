//! What an incident says about a server that hides when it was started, and what its next read proves.
use super::*;
use crate::{
    CollectionTarget, DiagnosticCheckpoint, DiagnosticRecoveryProof, SourcePartition,
    blocking::PollWatches,
    diagnostic_revision::{HistoryOf, Miss, ObservationBatch, TransitionViolation},
    source_read::tests::{
        at,
        episode::{Episode, Never, Signal, evidence},
        incident,
    },
};
use culprit_model::{
    ActivityKey, NativeActivityIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    coverage::HiddenStart,
};

const RIGHT: &str = "SEE THE START";

fn answer() -> UnplacedAnswer {
    UnplacedAnswer::new("started_at", None).needs(RIGHT)
}

/// One member of the database. `None` stands for a start that the server hides.
fn scope(member: &str, run: Option<&str>) -> DiagnosticScope<Never> {
    let scope = incident(Signal::Waits).scope;
    let member = SharedResourceIdentity {
        engine: scope.target.engine(),
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("cluster"),
        native: NativeIdentity::new(member),
    };
    let epoch = run.map(str::to_owned);
    DiagnosticScope {
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: epoch.clone() },
        native_epoch: epoch,
        ..scope
    }
}
/// The first member hides its start, and one of its sessions has been there since this minute.
fn hidden(ran_since: Option<u32>) -> DiagnosticScope<Never> {
    let hidden_start = Some(Box::new(HiddenStart { answer: answer(), ran_since: ran_since.map(at) }));
    DiagnosticScope { hidden_start, ..scope("one", None) }
}
fn opened_in(scope: DiagnosticScope<Never>) -> Episode {
    Episode(EpisodeHistory::start(scope, Signal::Waits, at(5), evidence("first")).unwrap())
}

/// What a read of this scope and minute makes of the incident. Its row can be of another scope than the first one.
fn after(before: &Episode, scope: &DiagnosticScope<Never>, minute: u32, shows_it: bool) -> Option<Episode> {
    let mut row = evidence(&format!("read {minute}"));
    row.source_scope_id = scope.receipt_scope_id().unwrap();
    let (input, now) = (row.capture_ref(), at(minute));
    let checkpoint = DiagnosticCheckpoint {
        controller_version: 1,
        target: scope.target.clone(),
        input: evidence("earlier").capture_ref(),
        watches: PollWatches::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![before.clone()],
    };
    let mut batch = ObservationBatch::admit(Some(&checkpoint), &[], scope, &input, &now, now.as_str()).unwrap();
    if shows_it {
        assert!(batch.is_ongoing(&before.0.signal), "it goes on and no second one opens");
        assert!(batch.observe(&before.0.signal, &row, |_, _| Ok(())).unwrap());
    }
    let over = || Miss::Over(DiagnosticRecoveryProof::CompleteScope { capture: input.clone() });
    let absent = |_: &Episode| Some(crate::diagnostic_revision::Absence { miss: over(), issue: None });
    batch.review_absences(|_, _| false, absent);
    let commit = batch.finish().unwrap();
    assert!(commit.refusals.is_empty(), "{:?}", commit.refusals);
    commit.revisions.into_iter().next().map(|revision| revision.episode)
}
fn gap(episode: &Episode) -> Option<(UtcInstant, UtcInstant)> {
    let gap = episode.0.hidden_run.as_ref().expect("a server that hides its start").gap.clone()?;
    Some((gap.from, gap.until))
}

#[test]
fn an_incident_goes_on_while_its_server_hides_the_start_and_says_when_that_is_open() {
    let first = opened_in(hidden(Some(1)));
    assert_eq!((first.0.hidden_run.as_ref().map(|run| &run.answer), gap(&first)), (Some(&answer()), None));
    let proven = after(&first, &hidden(Some(4)), 6, true).unwrap();
    assert_eq!((&proven.0.id, gap(&proven)), (&first.0.id, None), "a session was there before the last read");

    // A session that came at the same moment as the last read, or none at all, proves nothing.
    for ran_since in [Some(6), Some(7), None] {
        let open = after(&proven, &hidden(ran_since), 8, true).unwrap();
        assert_eq!((&open.0.id, gap(&open)), (&first.0.id, Some((at(6), at(8)))), "{ran_since:?}");
        let later = after(&open, &hidden(None), 9, true).unwrap();
        assert_eq!(gap(&later), Some((at(6), at(8))), "the first time that nobody knew it stays");
        assert_eq!(open.0.check_successor(&later.0), Ok(()));
        assert!(later.0.holds_together());
    }
}

/// The time since which the server certainly ran is no start. It moves with the sessions that happen to be there, and with
/// each new connection, so a move is no sign of a restart.
#[test]
fn the_proven_time_can_move_and_only_one_after_the_last_read_leaves_a_restart_open() {
    let first = opened_in(hidden(Some(3)));
    let moves = [("stays", 3, false), ("later", 4, false), ("earlier", 1, false), ("past the last read", 6, true)];
    for (name, ran_since, is_open) in moves {
        let mut before = first.clone();
        for minute in [8, 11, 14] {
            // The last read was three minutes ago, and the first one at minute 5.
            let since = if ran_since > 5 { minute - 1 } else { ran_since };
            let next = after(&before, &hidden(Some(since)), minute, true).unwrap_or_else(|| panic!("{name}: a step"));
            assert_eq!((&next.0.id, gap(&next)), (&first.0.id, is_open.then(|| (at(5), at(8)))), "{name}");
            assert_eq!(next.0.last_seen_at, at(minute), "{name}: the read counts");
            before = next;
        }
        let ended = after(&before, &hidden(Some(ran_since)), 16, false).unwrap();
        assert!(ended.0.lifecycle.has_ended() && ended.0.recovery_is_consistent(), "{name}");
    }
}

#[test]
fn a_right_that_is_granted_or_taken_away_ends_no_incident_and_opens_no_second_one() {
    let (shows, hides) = (scope("one", Some("run")), hidden(Some(1)));
    for (before, now) in [(&shows, &hides), (&hides, &shows)] {
        let first = opened_in(before.clone());
        let seen = after(&first, now, 6, true).unwrap();
        assert_eq!((&seen.0.id, &seen.0.scope, gap(&seen)), (&first.0.id, before, None));
        assert!(seen.0.latest.source_scope_id != before.receipt_scope_id().unwrap(), "a capture of the other kind");
        // Both kinds of reads can go on with it and end it from now on.
        for next in [&shows, &hides] {
            assert_eq!(after(&seen, next, 7, true).unwrap().0.id, first.0.id);
            let ended = after(&seen, next, 7, false).unwrap();
            assert!(ended.0.lifecycle.has_ended() && ended.0.recovery_is_consistent());
        }
    }
}

/// A request that this poll showed at that minute.
fn request(poll: &DiagnosticScope<Never>, minute: u32) -> ActivityRequestFocus<()> {
    let mut parent = evidence(&format!("read {minute}"));
    parent.source_scope_id = poll.receipt_scope_id().unwrap();
    ActivityRequestFocus {
        parent,
        target: poll.target.clone(),
        partition: poll.partition.clone(),
        database_writable: Some(true),
        source: poll.source.clone(),
        epoch: poll.native_epoch.clone(),
        original_observed_at: at(minute).as_str().into(),
        original: (),
        statement_identity: None,
    }
}

#[test]
fn an_incident_asks_about_a_request_of_a_later_poll_that_shows_or_hides_the_start() {
    let (shows, hides) = (scope("one", Some("run")), hidden(Some(1)));
    for (before, now) in [(&shows, &hides), (&hides, &shows)] {
        let seen = after(&opened_in(before.clone()), now, 6, true).unwrap().0;
        assert!(seen.matches_request_source(&request(now, 6)));
        let elsewhere = DiagnosticScope { source: "others".into(), ..now.clone() };
        for other in [&scope("two", now.native_epoch.as_deref()), &elsewhere] {
            assert!(!seen.matches_request_source(&request(other, 6)), "another copy or source: {other:?}");
        }
        assert!(!seen.matches_request_source(&request(now, 7)), "no poll of this incident");
    }
    let shown = after(&opened_in(shows.clone()), &hides, 6, true).unwrap().0;
    assert!(!shown.matches_request_source(&request(&scope("one", Some("next run")), 6)), "both say it and differ");
    let shown = opened_in(shows).0;
    assert!(!shown.matches_request_source(&request(&scope("one", None), 5)), "no poll of it said that it's hidden");
}

/// The poll of a whole server names no database. After a restart the question belongs to the run that showed the request.
#[test]
fn a_question_about_a_request_of_a_server_goes_to_the_run_that_showed_it() {
    let server = |run: &str| {
        let database = scope("one", Some(run));
        let resource = SharedResourceIdentity {
            kind: SharedResourceKind::Instance,
            ..database.partition.member().unwrap().clone()
        };
        let partition = SourcePartition::InstanceLocal { member: Some(resource.clone()), epoch: Some(run.into()) };
        DiagnosticScope { target: CollectionTarget::Shared(resource), partition, ..database }
    };
    let (opened, restarted) = (server("run"), server("next run"));
    assert!(opened.is_valid() && restarted.is_valid());
    // An answer about a hidden start says nothing about a poll that shows it.
    for hidden in [None, Some(&answer())] {
        assert_eq!(opened.in_the_run_of(&request(&restarted, 6), hidden), restarted);
    }
}

#[test]
fn only_the_same_copy_goes_on_with_it_and_only_if_one_of_the_two_hides_its_start() {
    let first = opened_in(hidden(Some(1)));
    let other_copy = DiagnosticScope { hidden_start: hidden(Some(1)).hidden_start, ..scope("two", None) };
    assert!(first.0.is_known_in(&hidden(None)) && first.0.is_known_in(&scope("one", Some("run"))));
    assert!(!first.0.is_known_in(&other_copy) && !first.0.is_known_in(&scope("two", Some("run"))));
    let elsewhere = DiagnosticScope { source: "others".into(), ..hidden(None) };
    assert!(!first.0.is_known_in(&elsewhere));

    let shown = opened_in(scope("one", Some("run")));
    assert!(shown.0.is_known_in(&hidden(None)) && !shown.0.is_known_in(&scope("one", Some("next run"))));
    assert!(!shown.0.is_known_in(&scope("one", None)), "its engine doesn't say that sessions can be followed");
}

#[test]
fn a_start_that_can_be_read_again_tells_a_restart_from_a_granted_right() {
    let first = opened_in(hidden(Some(1)));
    let shows = scope("one", Some("run"));
    let ended = |started: u32| {
        first.0.ended_by_new_process(&shows, &evidence("next").capture_ref(), &at(9), Some(&at(started)))
    };
    assert_eq!(ended(1), None, "the server ran all the time");
    assert!(matches!(ended(7), Some(DiagnosticRecoveryProof::ServerRestarted { at: started, .. }) if started == at(7)));
    let nobody_knows = first.0.ended_by_new_process(&hidden(None), &evidence("next").capture_ref(), &at(9), None);
    assert_eq!(nobody_knows, None);

    // What the restart ended doesn't go on, whatever the read shows.
    let (row, now) = (evidence("next"), at(9));
    let (input, target) = (row.capture_ref(), first.0.scope.target.clone());
    let checkpoint = DiagnosticCheckpoint {
        controller_version: 1,
        target,
        input: evidence("earlier").capture_ref(),
        watches: PollWatches::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![first.clone()],
    };
    let batch = || ObservationBatch::admit(Some(&checkpoint), &[], &shows, &input, &now, now.as_str()).unwrap();
    assert!(batch().is_ongoing(&first.0.signal) && !batch().without(|_| true).is_ongoing(&first.0.signal));
}

#[test]
fn what_is_known_about_the_run_stays_known_and_fits_the_times_of_the_incident() {
    let first = opened_in(hidden(Some(1)));
    let open = after(&first, &hidden(None), 8, true).unwrap();
    let changed = |change: &dyn Fn(&mut HistoryOf<Episode>)| {
        let mut next = open.0.clone();
        change(&mut next);
        next
    };
    let forgotten = changed(&|next| next.hidden_run = None);
    assert_eq!(open.0.check_successor(&forgotten), Err(TransitionViolation::HiddenRun));
    assert!(!forgotten.holds_together(), "its own scope says that the start is hidden");
    let closed = changed(&|next| next.hidden_run.as_mut().unwrap().gap = None);
    assert_eq!(open.0.check_successor(&closed), Err(TransitionViolation::HiddenRun));
    let other = changed(&|next| next.hidden_run.as_mut().unwrap().answer = UnplacedAnswer::new("name", None));
    assert_eq!(open.0.check_successor(&other), Err(TransitionViolation::HiddenRun));

    for (from, until) in [(4, 8), (5, 9), (8, 8), (8, 5)] {
        let wrong = changed(&|next| {
            next.hidden_run.as_mut().unwrap().gap = Some(RunGap { from: at(from), until: at(until) });
        });
        assert!(!wrong.holds_together(), "{from} to {until}");
    }
}

#[test]
fn a_scope_hides_only_the_start_of_a_server_that_names_itself() {
    assert!(hidden(None).is_valid() && hidden(None).follows_sessions());
    assert!(scope("one", Some("run")).follows_sessions() && !scope("one", None).follows_sessions());
    let hidden_start = hidden(None).hidden_start;
    let knows_both = DiagnosticScope { hidden_start: hidden_start.clone(), ..scope("one", Some("run")) };
    let unnamed =
        DiagnosticScope { partition: SourcePartition::InstanceLocal { member: None, epoch: None }, ..hidden(None) };
    let target = DiagnosticScope { partition: SourcePartition::Target, ..hidden(None) };
    assert!(!knows_both.is_valid() && !unnamed.is_valid() && !target.is_valid());
    assert!(matches!(hidden(None).target, CollectionTarget::Database(_)));
    assert_eq!(hidden(None).key().unwrap(), scope("one", None).key().unwrap(), "it isn't part of who that is");
}

/// The poll before could have seen the start, so the scope of the incident alone doesn't say what is hidden now.
#[test]
fn a_question_takes_the_run_of_its_own_poll() {
    let answer = hidden(None).hidden_start.unwrap().answer;
    let asks = |scope: &DiagnosticScope<Never>, epoch: Option<&str>| {
        let of_poll = self::scope("one", epoch);
        scope.in_run(of_poll.partition, of_poll.native_epoch, Some(&answer))
    };
    for incident in [scope("one", Some("run")), hidden(None), hidden(Some(3))] {
        let known = asks(&incident, Some("run"));
        assert_eq!(known, scope("one", Some("run")), "nothing is hidden from this poll");
        let unknown = asks(&incident, None);
        assert_eq!(unknown, hidden(None), "a proof about another time isn't one for this poll");
        assert!(known.is_valid() && unknown.is_valid());
    }
}

/// A session doesn't outlive its server. So its own row proves that the server ran through, and the row of somebody else
/// who waits for the same thing doesn't.
#[test]
fn only_the_row_of_the_same_session_leaves_no_restart_open() {
    let row_of = |session: &str| {
        let session = NativeActivityIdentity { id: session.into(), generation: "logged in".into() };
        let key = ActivityKey { session, request: None, transaction: None };
        DiagnosticEvidenceRef { native_key: NativeRecordIdentity::Activity(key), ..evidence("read 8") }
    };
    for (next, open) in [("51", None), ("52", Some((at(5), at(8))))] {
        let mut incident = opened_in(hidden(None));
        incident.0.latest = row_of("51");
        incident.0.goes_on_at(&hidden(None), &at(8), &row_of(next));
        assert_eq!(gap(&incident), open, "session {next}");
    }
}

/// Its next poll may have asked another server, on which nobody waits.
#[test]
fn a_poll_without_the_run_ends_an_incident_only_if_the_server_said_that_it_hides_it() {
    let ended = |opened: &DiagnosticScope<Never>, then: &DiagnosticScope<Never>| {
        let mut incident = opened_in(opened.clone()).0;
        let own = opened.receipt_scope_id().unwrap();
        incident.first.source_scope_id.clone_from(&own);
        incident.latest.source_scope_id.clone_from(&own);
        incident.find_in(then);
        let healthy = DiagnosticEvidenceRef { source_scope_id: own, ..evidence("healthy") };
        incident.accepts_recovery(&DiagnosticRecoveryProof::CompleteScope { capture: healthy.capture_ref() })
    };
    let silent = scope("one", None);
    assert!(!ended(&silent, &silent));
    assert!(ended(&silent, &hidden(None)), "a later poll says what the first one left out");
    assert!(ended(&hidden(None), &hidden(None)) && ended(&scope("one", Some("run")), &silent));
}

/// Two servers of a pool can have the same start time. Without a name, the session of the next poll can be on the other one.
#[test]
fn the_sessions_of_a_server_without_a_name_cannot_be_followed() {
    let unnamed = DiagnosticScope {
        partition: SourcePartition::InstanceLocal { member: None, epoch: Some("run".into()) },
        ..scope("one", Some("run"))
    };
    assert!(unnamed.is_valid() && !unnamed.follows_sessions());
    let of_no_run = DiagnosticScope { partition: SourcePartition::Target, ..scope("one", None) };
    assert!(of_no_run.is_valid() && !of_no_run.follows_sessions());

    // So a poll that shows nobody any more ends nothing there.
    let mut poll = crate::activity::tests::description(0, true);
    poll.coverage.source.clone_from(&unnamed.source);
    let ends = |scope: &DiagnosticScope<Never>| scope.can_resolve_activity(&poll);
    assert!(ends(&scope("one", Some("run"))) && ends(&hidden(None)));
    assert!(!ends(&unnamed) && !ends(&of_no_run));
    assert!(!ends(&DiagnosticScope { source: "others".into(), ..hidden(None) }));
}

#[test]
fn a_request_belongs_to_an_incident_only_with_the_same_server_and_the_same_run() {
    let scope_of = |member, run| scope(member, Some(run));
    let asks = |poll: &DiagnosticScope<Never>| scope_of("one", "run").matches_participant(&request(poll, 6));
    assert!(asks(&scope_of("one", "run")));
    assert!(!asks(&scope_of("two", "run")) && !asks(&scope_of("one", "next run")));
    assert!(!asks(&DiagnosticScope { source: "others".into(), ..scope_of("one", "run") }));

    // An engine with one name for all of its servers has only the run to tell two of them apart.
    let nameless = |run| DiagnosticScope { partition: SourcePartition::Target, ..scope_of("one", run) };
    assert!(nameless("run").matches_participant(&request(&nameless("run"), 6)));
    assert!(!nameless("run").matches_participant(&request(&nameless("next run"), 6)));
}

//! What a saved incident may say of itself. It's read back after a restart of the collector, and nothing else has its past.
use super::*;
use crate::{
    blocking::{CaseLink, KnownBy, SeenQueue},
    diagnostic_revision::{EarlierIncident, HistoryOf, Moment, NotFollowed, Recurrence, kept_answers::tests::texts},
    source_read::tests::{
        at,
        episode::{Episode, Signal, evidence},
        incident,
    },
};

type History = HistoryOf<Episode>;
type Change<'a> = &'a dyn Fn(&mut History);

/// The row of a poll with this name, in the scope of the incident.
fn row(name: &str) -> DiagnosticEvidenceRef {
    let source_scope_id = incident(Signal::Waits).scope.receipt_scope_id().unwrap();
    DiagnosticEvidenceRef { source_scope_id, ..evidence(name) }
}

/// An incident that three polls saw, and the second one saw the most.
fn whole() -> History {
    let mut open: History =
        EpisodeHistory::start(incident(Signal::Waits).scope, Signal::Waits, at(0), row("first")).unwrap();
    open.observe(&at(5), &row("latest")).unwrap();
    open.peak = Some(row("peak"));
    open
}

/// A reader opens the polls that an incident names, and a later incident names this one. With a part of another incident in
/// it, both would show something that never was.
#[test]
fn a_saved_incident_rests_on_its_own_polls_and_no_part_of_it_contradicts_another() {
    let after = |open: &mut History, id: &str, lifecycle| {
        open.earlier = Some(EarlierIncident { id: id.into(), first_seen_at: at(0), lifecycle, ended_at: at(1) });
    };
    let goes_on_in = |open: &mut History, id: &str| {
        open.goes_on_in = Some(CaseLink { id: id.into(), first_seen_at: at(0), known_by: KnownBy::Name });
    };
    let given_up = || Some(NotFollowed { rule: None, since: at(6) });
    let check = |change: Change| {
        let mut open = whole();
        change(&mut open);
        // The copy for a reader without the originals has only the parts themselves.
        (open.holds_together(), open.validates_observations(&open.first, |_| true))
    };
    let right: [(&str, Change); 5] = [
        ("three polls", &|_| {}),
        ("two polls", &|open| open.peak = None),
        ("it goes on in another one", &|open| goes_on_in(open, &"b".repeat(64))),
        ("the one before was given up", &|open| after(open, &"b".repeat(64), DiagnosticLifecycle::NotFollowed)),
        ("it was given up itself", &|open| {
            (open.lifecycle, open.not_followed) = (DiagnosticLifecycle::NotFollowed, given_up());
        }),
    ];
    for (name, change) in right {
        assert_eq!(check(change), (true, true), "{name}");
    }
    let contradictions: [(&str, Change); 13] = [
        ("an ID that no incident has", &|open| open.id = "a".repeat(63)),
        ("an event without an ID", &|open| open.investigation_event = Some(String::new())),
        ("it came back, and never was away", &|open| open.recurrence = Some(Recurrence::Statement(Default::default()))),
        ("a queue that nothing recognizes", &|open| open.queue = Some(Default::default())),
        ("one answer, kept twice", &|open| {
            kept_answers::keep(&mut open.answers, texts("first", &["waiter"]));
            open.answers.push(open.answers[0].clone());
        }),
        ("it ended before it began", &|open| (open.first_seen_at, open.last_seen_at) = (at(5), at(0))),
        ("one poll at two times", &|open| open.latest = open.first.clone()),
        ("it goes on in itself", &|open| goes_on_in(open, &open.id.clone())),
        ("given up, and nobody knows why", &|open| open.lifecycle = DiagnosticLifecycle::NotFollowed),
        ("open, and given up", &|open| open.not_followed = given_up()),
        ("the trouble before was over", &|open| after(open, &"b".repeat(64), DiagnosticLifecycle::Resolved)),
        ("the one before has no ID", &|open| after(open, "b", DiagnosticLifecycle::NotFollowed)),
        ("it comes after itself", &|open| after(open, &open.id.clone(), DiagnosticLifecycle::NotFollowed)),
    ];
    for (name, change) in contradictions {
        assert_eq!(check(change), (false, false), "{name}");
    }
    let of_others: [(&str, Change); 5] = [
        ("the ID of another incident", &|open| open.id = "a".repeat(64)),
        ("a poll of another server", &|open| open.latest.source_scope_id = "a".repeat(64)),
        ("the peak was on another server", &|open| open.peak.as_mut().unwrap().source_scope_id = "a".repeat(64)),
        ("a row that nobody can open", &|open| open.peak.as_mut().unwrap().payload_sha256 = "".into()),
        ("a wait that was only a moment", &|open| *open = open.clone().with_moments(&[Moment::at(&at(1))], None)),
    ];
    for (name, change) in of_others {
        assert_eq!(check(change), (true, false), "{name}");
    }
    let open = whole();
    assert!(!open.validates_observations(&evidence("of another scope"), |_| true));
    for other in ["first", "latest", "peak"] {
        assert!(!open.validates_observations(&open.first, |seen| *seen != row(other)), "{other} shows something else");
    }
}

/// The archive keeps every revision. If a later one took something back, the time line would contradict itself.
#[test]
fn a_later_revision_takes_back_nothing_that_was_known_before() {
    use TransitionViolation::{Queue, Recovery};
    let step = |before: &History, change: Change| {
        let mut next = before.clone();
        change(&mut next);
        before.check_successor(&next)
    };
    let seen_again = |next: &mut History| (next.latest, next.last_seen_at) = (row("fourth"), at(6));
    let gone = |poll: &str| Some(DiagnosticRecoveryProof::CompleteScope { capture: row(poll).capture_ref() });
    let given_up = |since| Some(NotFollowed { rule: None, since: at(since) });
    let queue = || Some(SeenQueue { head: None, lock_digest: None, only_counted: true });
    let open = whole();
    let with_a_queue = |next: &mut History| {
        seen_again(next);
        next.queue = queue();
    };
    assert_eq!((step(&open, &seen_again), step(&open, &with_a_queue)), (Ok(()), Ok(())));
    assert_eq!(step(&open, &|next| next.queue = queue()), Err(Queue), "no poll showed anybody who waits");

    let over = History { lifecycle: DiagnosticLifecycle::Resolved, recovery: gone("fourth"), ..open.clone() };
    let lifecycle = DiagnosticLifecycle::NotFollowed;
    let left = History { lifecycle, not_followed: given_up(6), ..open };
    assert_eq!((step(&over, &|_| {}), step(&left, &|_| {})), (Ok(()), Ok(())), "an answer can still come");
    let refused: [(&str, &History, Change); 5] = [
        ("another proof", &over, &|next| next.recovery = gone("fifth")),
        ("seen after its end", &over, &seen_again),
        ("a higher peak after its end", &over, &|next| next.peak = Some(row("fourth"))),
        ("another reason to give it up", &left, &|next| next.not_followed = given_up(7)),
        ("seen after it was given up", &left, &seen_again),
    ];
    for (name, before, change) in refused {
        assert_eq!(step(before, change), Err(Recovery), "{name}");
    }
}

/// The hour in which the work started again is the end of the pause, so it is before the read of that hour.
#[test]
fn an_incident_comes_back_with_a_new_row_after_the_start_of_its_hour() {
    let quiet = || {
        let mut over = whole();
        (over.signal, over.lifecycle) = (Signal::Work, DiagnosticLifecycle::Resolved);
        over.recovery = Some(DiagnosticRecoveryProof::QuietHours {
            capture: row("quiet").capture_ref(),
            since: at(6),
            until: at(7),
        });
        over
    };
    let again = |resumed, read, name: &str| quiet().come_back(&at(resumed), &at(read), &row(name)).is_ok();
    assert!(again(8, 9, "again"));
    assert!(!again(9, 9, "again") && !again(10, 9, "again"));
    assert!(!again(8, 9, "latest"), "the row that showed it before the pause");
}

/// A read of an hour before the last sighting can't show that the work is over.
#[test]
fn quiet_hours_or_a_new_history_end_the_work_only_after_it_was_last_seen() {
    let ends = |change: fn(&mut History), proof: fn(DiagnosticCaptureRef) -> DiagnosticRecoveryProof| {
        let mut work = whole();
        work.signal = Signal::Work;
        work.scope.native_epoch = Some("run".into());
        change(&mut work);
        work.accepts_recovery(&proof(row("quiet").capture_ref()))
    };
    let quiet = |since, until| DiagnosticRecoveryProof::QuietHours {
        capture: row("quiet").capture_ref(),
        since: at(since),
        until: at(until),
    };
    assert!(ends(|_| {}, |capture| DiagnosticRecoveryProof::QuietHours { capture, since: at(5), until: at(9) }));
    let work = HistoryOf::<Episode> { signal: Signal::Work, ..whole() };
    assert!(!work.accepts_recovery(&quiet(4, 9)), "it was seen in the first of these hours");
    assert!(!work.accepts_recovery(&quiet(9, 9)), "no hour at all");
    assert!(ends(|_| {}, |capture| DiagnosticRecoveryProof::HistoryReplaced { capture, at: at(5) }));
    assert!(!ends(|_| {}, |capture| DiagnosticRecoveryProof::HistoryReplaced { capture, at: at(4) }));
    let without_a_run = |work: &mut History| work.scope.native_epoch = None;
    assert!(!ends(without_a_run, |capture| DiagnosticRecoveryProof::HistoryReplaced { capture, at: at(5) }));
}

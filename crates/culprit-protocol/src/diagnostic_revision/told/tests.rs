//! Each test takes an incident through the steps that the collector writes, and asks which of them a reader gets.
use super::*;
use crate::{
    ActivityWaitOwner, CollectionTarget, DiagnosticAnalysisStatus as Status, DiagnosticEvidenceRef,
    DiagnosticLifecycle,
    blocking::WaitHead,
    diagnostic_revision::{CountedAround, DiagnosticReferences, HistoryOf, Miss, primary_investigation_progress},
    source_read::{
        SourceReadStage, SourceReadStageState as State,
        tests::{
            at,
            episode::{Answer, Asked, Episode, Question, Signal, database, evidence},
            incident,
        },
    },
};
use DiagnosticAnalysisIssue as Issue;
use DiagnosticInvestigationOutcome::{Admitted, Captured, Refused, Stopped};
use culprit_model::{
    LimitedResource, MeasurementScope,
    error::{PressureReading, SourceRefusal},
    i18n::Message,
    message,
};

type History = HistoryOf<Episode>;

/// What was asked, with the words for what it found if only its event has them.
#[derive(Clone, serde::Serialize)]
struct Asking {
    #[serde(skip)]
    finding: Option<Message>,
}
impl DiagnosticReferences for Asking {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::empty()
    }
}
impl FocusIntent for Asking {
    type Episode = Episode;
    fn is_valid(&self) -> bool {
        true
    }
    fn target(&self) -> &CollectionTarget {
        static TARGET: std::sync::LazyLock<CollectionTarget> = std::sync::LazyLock::new(database);
        &TARGET
    }
    fn accepts_episode(&self, _: &Episode) -> bool {
        true
    }
    fn accepts_outcome(&self, _: &Episode, _: &DiagnosticInvestigationOutcome) -> bool {
        true
    }
    fn shared_owner(&self) -> Option<&DiagnosticEvidenceRef> {
        None
    }
    fn finding(&self, _: Option<u32>) -> Option<Message> {
        self.finding.clone()
    }
    fn recorded_recipe(&self) -> (&str, u32) {
        ("fixture", 1)
    }
}

/// An incident and the numbers of the revisions that its reader got.
struct Told {
    now: History,
    published: Vec<u64>,
}
impl Told {
    fn of(now: History) -> Self {
        assert!(now.is_news() && now.told_before().is_none(), "the first one always goes out");
        Self { now, published: vec![1] }
    }

    fn step(
        &mut self,
        change: impl FnOnce(&mut History),
        event: Option<(Asking, DiagnosticInvestigationOutcome)>,
    ) -> bool {
        let event = event.map(|(asking, outcome)| DiagnosticInvestigationEvent {
            intent: Box::new(asking),
            attempt: None,
            source_work: SourceWorkState::NotStarted,
            outcome,
        });
        self.step_of(change, event)
    }

    fn step_of(
        &mut self,
        change: impl FnOnce(&mut History),
        event: Option<DiagnosticInvestigationEvent<Asking>>,
    ) -> bool {
        let mut next = self.now.clone();
        change(&mut next);
        next.revision = self.now.revision.checked_next().unwrap();
        next.told = self.now.told_after(&next, event.as_ref());
        assert!(next.told.is_valid(next.revision));
        let before = self.published.last().copied();
        assert_eq!(next.told_before().map(EpisodeRevision::get), before, "a reader's chain has no hole");
        // Somebody who restores the incident from its record goes on the same way.
        next = restored(&next);
        let is_news = next.is_news();
        if is_news {
            self.published.push(next.revision.get());
        }
        self.now = next;
        is_news
    }

    /// The general question gets this event.
    fn general(&mut self, outcome: DiagnosticInvestigationOutcome) -> bool {
        let known = self.now.issue.clone();
        let (analysis, issue) = primary_investigation_progress(false, &outcome, known.as_ref());
        self.step(|next| (next.analysis, next.issue) = (analysis, issue), Some((asking(), outcome)))
    }

    /// The follow-up about the source gets this event.
    fn followup(&mut self, outcome: DiagnosticInvestigationOutcome) -> bool {
        let state = outcome.source_read_state().unwrap();
        let lifecycle = self.now.lifecycle;
        let change = |next: &mut History| {
            next.source_reads.transition(&Asked::new(Question::Live), state, lifecycle).unwrap();
        };
        self.step(change, Some((asking(), outcome)))
    }

    /// A question about everybody in the poll leaves the state of the incident as it is.
    fn beside(&mut self, outcome: DiagnosticInvestigationOutcome) -> bool {
        self.step(|_| (), Some((asking(), outcome)))
    }

    fn poll(&mut self, minute: u32, found: &Issue) -> bool {
        let seen = evidence(&format!("poll-{minute}"));
        let reason = Issue::after_poll(self.now.issue.as_ref(), found.clone());
        self.step(
            |next| {
                next.observe(&at(minute), &seen).unwrap();
                (next.analysis, next.issue) = (Status::Deferred, Some(reason));
            },
            None,
        )
    }
}

fn asking() -> Asking {
    Asking { finding: None }
}

/// The incident as the journal or the archive gives it back.
fn restored(history: &History) -> History {
    let kept: super::Told = serde_json::from_value(serde_json::to_value(&history.told).unwrap()).unwrap();
    assert_eq!(kept, history.told);
    History { told: kept, ..history.clone() }
}

fn with_a_followup(state: State<Answer>) -> History {
    let mut history = incident(Signal::Waits);
    let stage = SourceReadStage::new(Asked::new(Question::Live), state);
    history.source_reads = SourceReadStages::from_stages(vec![stage]).unwrap();
    history
}

fn busy(value: f64) -> PressureReading {
    PressureReading {
        scope: MeasurementScope::Server,
        resource: Some(LimitedResource::Cpu),
        metric: Some("avg_instance_cpu_percent".into()),
        value: Some(value),
        limit: Some(80.0),
        sample_age_seconds: Some(value as u32 % 60),
    }
}
fn put_off(load: PressureReading) -> DiagnosticInvestigationOutcome {
    Refused { issue: Issue::PutOff { load } }
}
fn captured() -> DiagnosticInvestigationOutcome {
    Captured { capture: evidence("answer").capture_ref(), found: None }
}

#[test]
fn a_reader_gets_the_opening_the_answer_and_the_end_and_not_that_the_question_ran() {
    let mut told = Told::of(incident(Signal::Waits));
    assert!(!told.general(Admitted) && !told.general(captured()));
    let answer = |next: &mut History| next.analysis = Status::Recorded;
    assert!(told.step(answer, None));
    let end = |next: &mut History| {
        let proof = crate::DiagnosticRecoveryProof::CompleteScope { capture: evidence("quiet").capture_ref() };
        next.mark_absent(Miss::Over(proof), &at(5), |_, _| false).unwrap();
    };
    assert!(told.step(end, None));
    assert_eq!((told.published, told.now.told_before().map(EpisodeRevision::get)), (vec![1, 4, 5], Some(4)));
}

#[test]
fn a_question_that_nobody_answered_is_news() {
    for asked_before in [false, true] {
        let mut told = Told::of(incident(Signal::Waits));
        assert!(!asked_before || !told.general(Admitted));
        assert!(told.general(Stopped { issue: Issue::EvidenceUnavailable }));
        // Whoever asks again finds the same, and that is told.
        assert!(told.general(Admitted), "the question is asked after all");
        assert!(told.general(Stopped { issue: Issue::EvidenceUnavailable }));
    }
}

/// The collector tries it every few minutes, for hours, on a server that is in trouble.
#[test]
fn twenty_tries_that_twenty_loads_put_off_are_one_piece_of_news_and_another_resource_is_a_second() {
    type Ask = fn(&mut Told, DiagnosticInvestigationOutcome) -> bool;
    let asks: [(&str, History, Ask); 3] = [
        ("general", incident(Signal::Waits), Told::general),
        ("follow-up", with_a_followup(State::Pending), Told::followup),
        ("beside", incident(Signal::Waits), Told::beside),
    ];
    for (question, opened, ask) in asks {
        let mut told = Told::of(opened);
        for attempt in 0..20 {
            assert!(!ask(&mut told, Admitted), "{question}: that it runs again is no news");
            let is_news = ask(&mut told, put_off(busy(92.0 + f64::from(attempt) / 10.0)));
            assert_eq!(is_news, attempt == 0, "{question}: try {attempt}");
        }
        let other =
            PressureReading { resource: Some(LimitedResource::Workers), metric: Some("workers".into()), ..busy(99.0) };
        assert!(!ask(&mut told, Admitted));
        assert!(ask(&mut told, put_off(other.clone())), "{question}");
        let other_limit = PressureReading { limit: Some(70.0), ..other };
        assert!(!ask(&mut told, Admitted));
        assert!(ask(&mut told, put_off(other_limit)), "{question}");
        assert!(!ask(&mut told, Admitted));
        assert_eq!(told.published, [1, 3, 43, 45], "{question}");
    }
}

/// The polls go on while the question is put off, and each of them is published because it saw the trouble again.
#[test]
fn a_poll_between_two_tries_does_not_make_the_next_one_news() {
    let mut told = Told::of(incident(Signal::Waits));
    assert!(!told.general(Admitted) && told.general(put_off(busy(92.0))));
    let mut measured = 92.0;
    for (minute, found) in [(1, Issue::Queued), (2, Issue::NoGapBetweenPolls), (3, Issue::Queued)] {
        assert!(told.poll(minute, &found));
        assert_eq!(told.now.issue, Some(Issue::PutOff { load: busy(measured) }), "that its turn comes says less");
        measured += 1.5;
        assert!(!told.general(Admitted) && !told.general(put_off(busy(measured))));
    }
    assert_eq!(told.published, [1, 3, 4, 7, 10]);
}

#[test]
fn a_reason_that_nobody_asks_ends_with_the_question_and_that_is_news() {
    let mut told = Told::of(incident(Signal::Waits));
    let not_asked = |next: &mut History| (next.analysis, next.issue) = (Status::Deferred, Some(Issue::CostUnqualified));
    assert!(told.step(not_asked, None));
    assert!(told.general(Admitted));
    assert_eq!((told.now.analysis, &told.now.issue), (Status::Collecting, &None));

    let refused = Refused { issue: Issue::Refused { refusal: SourceRefusal::NOT_OFFERED } };
    assert!(told.general(refused.clone()));
    assert!(!told.general(Admitted));
    assert!(!told.general(refused), "the server said the same again");
    // That its turn is still to come says no more than that there is no answer.
    let mut waits = Told::of(incident(Signal::Waits));
    assert!(!waits.step(|next| (next.analysis, next.issue) = (Status::Deferred, Some(Issue::Queued)), None));
    assert!(!waits.general(Admitted));
    let crowded = |next: &mut History| (next.analysis, next.issue) = (Status::Deferred, Some(Issue::NoGapBetweenPolls));
    assert!(waits.step(crowded, None));
}

#[test]
fn what_only_the_event_says_goes_out_with_it() {
    let found = Asking { finding: Some(message!("view.incident_history.title")) };
    let mut told = Told::of(incident(Signal::Waits));
    assert!(told.step(|_| (), Some((found, captured()))), "no later step says what it found");
    assert!(!told.beside(captured()));

    // A read that nobody saw end may still be running.
    let event = DiagnosticInvestigationEvent {
        intent: Box::new(asking()),
        attempt: None,
        source_work: SourceWorkState::Unconfirmed,
        outcome: put_off(busy(92.0)),
    };
    let reason = Issue::PutOff { load: busy(92.0) };
    assert!(told.general(put_off(busy(91.0))));
    assert!(told.step_of(|next| next.issue = Some(reason), Some(event)));
}

/// Whatever else changes is news. `says_the_same` names every field, so a new one doesn't compile until it is decided,
/// and this test shows that the decided ones are really compared.
#[test]
fn every_other_change_of_an_incident_is_news() {
    type Change = fn(&mut History);
    let changes: [(&str, Change); 12] = [
        ("lifecycle", |next| next.lifecycle = DiagnosticLifecycle::Uncertain),
        ("a partial answer", |next| (next.analysis, next.issue) = (Status::Partial, Some(Issue::Capacity))),
        ("last seen", |next| next.last_seen_at = at(1)),
        ("latest", |next| next.latest = evidence("other")),
        ("peak", |next| next.peak = Some(evidence("other"))),
        ("texts", |next| next.earlier_texts = Some(evidence("other").capture_ref())),
        ("every text", |next| next.has_every_text = true),
        ("named later", |next| next.can_be_named_later = true),
        ("history", |next| next.query_history = Some(evidence("other").capture_ref())),
        ("counters", |next| {
            let [before, after] = ["one", "other"].map(|name| evidence(name).capture_ref());
            next.counted_around = Some(CountedAround { before, after });
        }),
        ("one more question", |next| next.source_reads = with_a_followup(State::Pending).source_reads),
        ("a stopped question", |next| {
            next.source_reads = with_a_followup(State::Stopped { issue: Issue::Capacity }).source_reads;
        }),
    ];
    for (name, change) in changes {
        assert!(Told::of(incident(Signal::Waits)).step(change, None), "{name}");
    }
    assert!(!Told::of(incident(Signal::Waits)).step(|_| (), None), "nothing changed");
}

#[test]
fn whom_a_queue_waits_for_is_news_once_and_how_the_next_poll_recognizes_it_is_not() {
    let queue = |lock: &str, session: Option<&str>| SeenQueue {
        head: session.map(|id| WaitHead {
            owner: ActivityWaitOwner::Session { id: id.into(), generation: Some("1".into()) },
            transaction: None,
        }),
        lock_digest: Some(lock.repeat(64).into()),
        only_counted: false,
    };
    let mut told = Told::of(incident(Signal::Waits));
    assert!(!told.step(|next| next.queue = Some(queue("a", None)), None), "it still isn't known who it is");
    assert!(told.step(|next| next.queue = Some(queue("a", Some("61"))), None));
    assert!(!told.step(|next| next.queue = Some(queue("b", Some("61"))), None));
}

#[test]
fn the_numbers_of_what_was_told_have_to_follow_each_other() {
    let number = |number: u64| number.to_string().parse::<EpisodeRevision>().unwrap();
    let told = |revision, previous: Option<u64>| super::Told {
        revision: number(revision),
        previous: previous.map(number),
        beside: None,
    };
    assert!(super::Told::first().is_valid(number(1)) && super::Told::first().is_valid(number(7)));
    assert!(told(4, Some(1)).is_valid(number(6)));
    for (wrong, newest) in [(told(4, Some(1)), 3), (told(4, Some(4)), 9), (told(4, Some(5)), 9), (told(4, None), 9)] {
        assert!(!wrong.is_valid(number(newest)), "{wrong:?} {newest}");
    }
}

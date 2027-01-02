//! An incident that is over, or whose database nobody reads any more, and what becomes of its questions.
use super::*;
use crate::{
    ActivityPopulation, DiagnosticAnalysisStatus as Status, DiagnosticRecoveryProof, SourcePartition,
    collector_fleet::DiagnosticAnalysisIssue as Issue,
    diagnostic_revision::{
        DiagnosticInvestigationEvent, DiagnosticRevision, EpisodeHistory, HistoryOf, Miss, NotFollowed,
        TransitionViolation,
    },
    diagnostic_scope::{DiagnosticPopulation, DiagnosticScope},
};
use DiagnosticLifecycle::{Active, Happened, NoLongerObserved, Resolved, Uncertain};
use culprit_model::{
    ErrorCode, MeasurementScope, UnplacedAnswer, UtcInstant,
    error::{PressureReading, SourceRefusal},
};

pub(crate) mod episode;
use episode::{Answer, Asked, Episode, Question, Signal, database, evidence, report};

type State = SourceReadStageState<Answer>;

pub(crate) fn at(minute: u32) -> UtcInstant {
    UtcInstant::parse(&format!("2026-10-01T10:{minute:02}:00Z")).unwrap()
}
pub(crate) fn incident(signal: Signal) -> HistoryOf<Episode> {
    let scope = DiagnosticScope {
        target: database(),
        partition: SourcePartition::Target,
        source: "waits".into(),
        population: DiagnosticPopulation::Activity { population: ActivityPopulation::ClientBackends },
        measurement_scope: MeasurementScope::Server,
        native_epoch: None,
        only_writer: false,
        hidden_start: None,
    };
    EpisodeHistory::start(scope, signal, at(0), evidence("first")).unwrap()
}
fn asking(states: [State; 2]) -> HistoryOf<Episode> {
    let focuses = [Question::Live, Question::Recorded].map(Asked::new);
    let stages = focuses.into_iter().zip(states).map(|(focus, state)| SourceReadStage::new(focus, state));
    HistoryOf::<Episode> {
        source_reads: SourceReadStages::from_stages(stages.collect()).unwrap(),
        ..incident(Signal::Waits)
    }
}
/// Why the questions of a database that nobody reads have no answer.
fn unread() -> Issue {
    Issue::SourceUnavailable { code: None, stopped: None }
}
fn denied() -> Issue {
    Issue::SourceUnavailable { code: Some(ErrorCode::PermissionDenied), stopped: None }
}
fn unobserved(before: &HistoryOf<Episode>) -> HistoryOf<Episode> {
    let mut after = before.clone();
    after.stop_observing(true, &unread()).unwrap();
    after
}
fn accepts(before: &HistoryOf<Episode>, after: &HistoryOf<Episode>) -> bool {
    Episode(before.clone()).accepts_read_transition(&Episode(after.clone()))
}
/// Whether this can be the next revision of the incident, if no question was asked or answered in between.
pub(crate) fn check_next(
    before: &HistoryOf<Episode>,
    mut next: HistoryOf<Episode>,
) -> std::result::Result<(), TransitionViolation> {
    assert!(next.come_after(before, None::<&DiagnosticInvestigationEvent<episode::Intent>>));
    let revision = DiagnosticRevision {
        id: String::new(),
        controller_version: 1,
        episode: Episode(next),
        previous_revision: Some(before.revision),
        inputs: vec![],
        analyzed_at: at(2),
        investigation: None,
    };
    revision.check_predecessor(Some(&Episode(before.clone())))
}

#[test]
fn an_incident_that_nobody_observes_ends_without_a_word_about_its_trouble() {
    let going_on = incident(Signal::Waits);
    assert_eq!(going_on.lifecycle, Active);
    for before in [Active, Uncertain].map(|lifecycle| HistoryOf::<Episode> { lifecycle, ..going_on.clone() }) {
        assert!(before.goes_on(false) && !before.lifecycle.has_ended());
        let ended = unobserved(&before);
        assert_eq!((ended.lifecycle, &ended.recovery), (NoLongerObserved, &None), "nothing proves that it is over");
        assert!(ended.lifecycle.has_ended() && !ended.goes_on(false));
        assert!(ended.recovery_is_consistent());
        assert_eq!((&ended.last_seen_at, &ended.latest), (&before.last_seen_at, &before.latest));
        assert_eq!(unobserved(&ended), ended, "it ends once");
    }
    let resolved = HistoryOf::<Episode> { lifecycle: Resolved, analysis: Status::Analyzed, ..going_on.clone() };
    assert!(resolved.lifecycle.has_ended() && !resolved.recovery_is_consistent(), "this one needs a proof");
    assert_eq!(unobserved(&resolved), resolved, "it was over before");

    // Only a read can show this one, and it goes on until something ends it, too.
    let seen_by_read = incident(Signal::SeenByRead);
    assert!(seen_by_read.lifecycle == Uncertain && seen_by_read.goes_on(false));
    assert_eq!(unobserved(&seen_by_read).lifecycle, NoLongerObserved);

    let ended = unobserved(&incident(Signal::Moment));
    assert_eq!((ended.lifecycle, ended.analysis), (Happened, Status::Unresolved), "only its question ends");
}

/// Somebody who reads the database again finds a new incident, because nobody saw what happened in between.
#[test]
fn an_incident_that_nobody_observed_never_goes_on() {
    let before = incident(Signal::Waits);
    let ended = unobserved(&before);
    let next = |change: &dyn Fn(&mut HistoryOf<Episode>), from: &HistoryOf<Episode>| {
        let mut next = from.clone();
        change(&mut next);
        check_next(from, next)
    };
    assert_eq!(next(&|next| next.lifecycle = NoLongerObserved, &before), Ok(()));
    let with_a_sample = |next: &mut HistoryOf<Episode>| {
        next.lifecycle = NoLongerObserved;
        next.latest = evidence("second");
        next.last_seen_at = at(1);
    };
    assert_eq!(next(&with_a_sample, &before), Err(TransitionViolation::Recovery), "a sample means that somebody reads");
    let not_followed = |next: &mut HistoryOf<Episode>| {
        let stopped = NotFollowed { rule: None, since: at(2) };
        next.stop_following(true, stopped).unwrap();
    };
    assert_eq!(next(&not_followed, &before), Ok(()));
    let with_the_refused_sample = |next: &mut HistoryOf<Episode>| {
        with_a_sample(next);
        next.lifecycle = DiagnosticLifecycle::NotFollowed;
    };
    assert_eq!(next(&with_the_refused_sample, &before), Err(TransitionViolation::Recovery));

    assert_eq!(next(&|_| (), &ended), Ok(()));
    for again in [Active, Uncertain, Resolved] {
        assert_eq!(next(&|next| next.lifecycle = again, &ended), Err(TransitionViolation::Recovery), "{again:?}");
    }
    assert!(ended.clone().observe(&at(1), &evidence("second")).is_err());
    let missed = |mut incident: HistoryOf<Episode>| incident.mark_absent(Miss::Open, &at(1), |_, _| false);
    assert!(missed(ended).is_err());
    assert!(before.clone().observe(&at(1), &evidence("second")).is_ok() && missed(before).is_ok());
}

/// It ends like one that nobody observes, and it says which rule broke. Its questions say the same.
#[test]
fn an_incident_that_nobody_can_follow_ends_with_the_rule_that_broke() {
    let stopped = NotFollowed { rule: Some("diagnostic.commit.size".into()), since: at(2) };
    let not_planned = Issue::NotPlanned { rule: stopped.rule.clone() };
    let end = |before: &HistoryOf<Episode>| {
        let mut after = before.clone();
        after.stop_following(true, stopped.clone()).unwrap();
        after
    };
    let before = asking([State::Pending, State::Collecting]);
    let ended = end(&before);
    assert_eq!((ended.lifecycle, ended.not_followed.as_ref()), (DiagnosticLifecycle::NotFollowed, Some(&stopped)));
    assert_eq!((ended.analysis, ended.issue.as_ref()), (Status::Unresolved, Some(&not_planned)));
    let states = ended.source_reads.iter().map(|stage| stage.state.clone()).collect::<Vec<_>>();
    assert_eq!(states, [State::Stopped { issue: not_planned }, State::Collecting], "one read is on the way");
    assert_eq!((&ended.last_seen_at, &ended.latest), (&before.last_seen_at, &before.latest));
    assert!(ended.following_is_consistent() && ended.recovery_is_consistent() && accepts(&before, &ended));
    assert!(ended.retained_in_checkpoint(false), "the next incident about this names it");
    assert_eq!(end(&ended), ended, "it ends once");
    assert_eq!(unobserved(&ended), ended);

    // The rule and the state only come together.
    let without_a_rule = HistoryOf::<Episode> { not_followed: None, ..ended.clone() };
    let still_open = HistoryOf::<Episode> { not_followed: Some(stopped.clone()), ..before.clone() };
    assert!(before.following_is_consistent());
    assert!(!without_a_rule.following_is_consistent() && !still_open.following_is_consistent());

    let moment = incident(Signal::Moment);
    assert_eq!(end(&moment), moment, "no other sample says anything about it");
}

#[test]
fn the_general_question_of_an_unobserved_incident_ends_with_the_best_reason() {
    let start = incident(Signal::Waits);
    let report = Some(report(evidence("report")));
    let after = |analysis, issue: Option<Issue>, report, asks_in_general| {
        let mut history = HistoryOf::<Episode> { analysis, issue, report, ..start.clone() };
        history.stop_observing(asks_in_general, &unread()).unwrap();
        (history.analysis, history.issue)
    };
    let own = || Some(Issue::Capacity);
    assert_eq!(after(Status::Pending, None, None, true), (Status::Unresolved, Some(unread())));
    assert_eq!(after(Status::Deferred, own(), None, true), (Status::Unresolved, Some(unread())), "it only waited");
    assert_eq!(after(Status::Deferred, Some(denied()), None, true), (Status::Unresolved, Some(denied())));
    assert_eq!(after(Status::Partial, own(), None, true), (Status::Unresolved, own()));
    assert_eq!(after(Status::Partial, None, None, true), (Status::Unresolved, Some(unread())));
    assert_eq!(after(Status::Partial, own(), report.clone(), true), (Status::Partial, own()), "a part is an answer");
    assert_eq!(after(Status::Analyzed, None, report, true), (Status::Analyzed, None));
    assert_eq!(after(Status::Collecting, None, None, true), (Status::Collecting, None), "its read is on the way");
    assert_eq!(after(Status::Pending, None, None, false), (Status::Pending, None), "it never asks this");
}

#[test]
fn both_kinds_of_questions_end_in_one_step_and_a_running_read_keeps_its_place() {
    let not_planned = Issue::NotPlanned { rule: None };
    for (before, after) in [
        (State::Pending, State::Stopped { issue: unread() }),
        (State::Deferred { issue: Issue::Capacity }, State::Stopped { issue: unread() }),
        (State::Refused { issue: denied() }, State::Stopped { issue: denied() }),
        (State::Refused { issue: not_planned }, State::Stopped { issue: unread() }),
        (State::Collecting, State::Collecting),
        (State::Stopped { issue: Issue::Capacity }, State::Stopped { issue: Issue::Capacity }),
    ] {
        let before = asking([State::Pending, before]);
        let ended = unobserved(&before);
        let states = ended.source_reads.iter().map(|stage| stage.state.clone()).collect::<Vec<_>>();
        assert_eq!(states, [State::Stopped { issue: unread() }, after]);
        assert_eq!(ended.analysis, Status::Unresolved);
        assert!(accepts(&before, &ended));
        assert!(ended.source_reads.iter().all(|stage| !stage.needs_admission()));
    }
}

/// As a poll ends an incident whose wait is gone, before its general question had an answer.
fn over(before: &HistoryOf<Episode>) -> HistoryOf<Episode> {
    let mut after = Episode(before.clone());
    let proof = DiagnosticRecoveryProof::CompleteScope { capture: evidence("quiet").capture_ref() };
    after.0.mark_absent(Miss::Over(proof), &at(1), |_, _| false).unwrap();
    let mut after = after.settle_recovery().unwrap().0;
    (after.analysis, after.issue) = (Status::Unresolved, Some(Issue::NativeContextGone));
    after
}

/// If this step were refused, no later poll could end the incident either.
#[test]
fn the_end_of_an_incident_closes_its_general_question_and_what_only_a_live_one_can_answer() {
    let not_planned = Issue::NotPlanned { rule: None };
    for open in
        [State::Pending, State::Deferred { issue: Issue::CostUnqualified }, State::Refused { issue: not_planned }]
    {
        for (lifecycle, analysis) in
            [(Active, Status::Pending), (Uncertain, Status::Deferred), (Active, Status::Partial)]
        {
            let asked = asking([open.clone(), State::Pending]);
            let before = HistoryOf::<Episode> { lifecycle, analysis, ..asked };
            let ended = over(&before);
            let states = ended.source_reads.iter().map(|stage| stage.state.clone()).collect::<Vec<_>>();
            assert_eq!(states, [State::Recovered, State::Pending], "the server has recorded what the other one asks");
            assert!(accepts(&before, &ended), "{open:?} {analysis:?}");
        }
    }
}

#[test]
fn the_end_of_an_incident_changes_nothing_else_about_its_questions() {
    let before = asking([State::Pending, State::Pending]);
    let ended = over(&before);
    let changed = |change: &dyn Fn(&mut HistoryOf<Episode>)| {
        let mut after = ended.clone();
        change(&mut after);
        accepts(&before, &after)
    };
    assert!(changed(&|_| ()));
    assert!(!changed(&|after| after.lifecycle = Uncertain), "nothing proves that it is over");
    assert!(!changed(&|after| after.analysis = Status::Analyzed), "nobody answered it");
    assert!(!changed(&|after| after.report = Some(report(evidence("report")))));
    let states = |states| asking(states).source_reads;
    assert!(!changed(&|after| after.source_reads = states([State::Recovered, State::Collecting])), "one was asked");
    let collecting = HistoryOf::<Episode> { analysis: Status::Collecting, ..before.clone() };
    assert!(!accepts(&collecting, &ended), "its read is on the way");
}

/// Only the end of all questions may change the general one and the follow-ups at once.
#[test]
fn no_other_change_ends_both_kinds_of_questions_in_one_step() {
    let before = asking([State::Pending, State::Pending]);
    let ended = unobserved(&before);
    let changed = |change: &dyn Fn(&mut HistoryOf<Episode>)| {
        let mut after = ended.clone();
        change(&mut after);
        accepts(&before, &after)
    };
    assert!(changed(&|_| ()));
    let stop_only = |state: State| {
        let stopped = State::Stopped { issue: unread() };
        asking([stopped, state]).source_reads
    };
    assert!(!changed(&|after| after.source_reads = stop_only(State::Pending)), "one is still open");
    assert!(!changed(&|after| after.source_reads = stop_only(State::Collecting)), "one was asked");
    assert!(!changed(&|after| after.analysis = Status::Analyzed), "nobody answered it");
    assert!(!changed(&|after| after.report = Some(report(evidence("report")))));
    assert!(changed(&|after| (after.analysis, after.issue) = (Status::Pending, None)), "it may not ask this at all");
    let collecting = HistoryOf::<Episode> { analysis: Status::Collecting, ..before.clone() };
    assert!(!accepts(&collecting, &ended), "its read is on the way");
}

#[test]
fn nothing_is_asked_about_an_unobserved_incident_and_a_part_is_all_that_anybody_will_know() {
    for question in [Question::Live, Question::Recorded] {
        let states = [Active, Uncertain, Resolved, Happened, NoLongerObserved, DiagnosticLifecycle::NotFollowed];
        let allowed = states.map(|state| question.can_start_during(state));
        let recorded = question == Question::Recorded;
        assert_eq!(allowed, [true, true, recorded, recorded, false, false], "{question:?}");
    }
    let owes = |lifecycle, analysis, has_report: bool, question| {
        let report = has_report.then(|| report(evidence("report")));
        let history = HistoryOf::<Episode> { lifecycle, analysis, report, ..incident(Signal::Waits) };
        ReadProgress::<Asked, Answer> { question, episode: &Episode(history) }.has_owed_question()
    };
    for question in [EpisodeQuestion::Primary, EpisodeQuestion::Observation] {
        assert!(owes(Active, Status::Partial, true, question));
        for ended in [Resolved, Happened, NoLongerObserved, DiagnosticLifecycle::NotFollowed] {
            assert!(!owes(ended, Status::Partial, true, question), "{ended:?}");
            assert!(owes(ended, Status::Partial, false, question), "{ended:?}");
            assert!(owes(ended, Status::Pending, true, question), "{ended:?}");
        }
    }
}

/// Shortly after the trouble a read can still find what the sessions ran, so a busy server is asked a while longer.
#[test]
fn a_busy_server_is_asked_for_an_hour_after_the_trouble() {
    let busy = || Issue::PutOff { load: PressureReading::without_sample(MeasurementScope::Server, None) };
    let after = |lifecycle, issue: Issue, minutes: i64| {
        let mut history = incident(Signal::Waits);
        (history.lifecycle, history.issue) = (lifecycle, Some(issue));
        let now = history.last_seen_at.datetime() + chrono::TimeDelta::minutes(minutes);
        history.stops_waiting_for_room(&UtcInstant::from_datetime(now).unwrap())
    };
    use DiagnosticLifecycle::{Active, Happened, Resolved};
    assert!(!after(Resolved, busy(), 60) && after(Resolved, busy(), 61));
    for (lifecycle, issue) in [(Active, busy()), (Happened, busy()), (Resolved, denied()), (Resolved, Issue::Queued)] {
        assert!(!after(lifecycle, issue.clone(), 24 * 60), "{lifecycle:?} {issue:?}");
    }
}

/// A server that hides its start answered, and nobody could say whether it was restarted since the trouble was seen. The same
/// question at once would get the same answer.
#[test]
fn a_question_whose_answer_did_not_count_waits_until_the_trouble_is_seen_again() {
    let hidden = UnplacedAnswer::new("sqlserver_start_time", None).needs("##MS_ServerStateReader##");
    let unproven = |seen_at: &UtcInstant| Issue::Refused { refusal: SourceRefusal::unproven_run(&hidden, seen_at, 0) };
    let is_due = |lifecycle, last_seen_at: UtcInstant, issue: Issue| {
        let history = asking([State::Refused { issue }, State::Pending]);
        let episode = Episode(HistoryOf::<Episode> { lifecycle, last_seen_at, ..history });
        let progress = ReadProgress::<Asked, Answer> { question: EpisodeQuestion::Primary, episode: &episode };
        let focus = Asked::new(Question::Live);
        assert_eq!(progress.needs_question(&focus), lifecycle == Active, "it stays open as long as its incident");
        progress.needs_admission(&focus)
    };
    assert!(!is_due(Active, at(3), unproven(&at(3))));
    assert!(is_due(Active, at(4), unproven(&at(3))));
    assert!(!is_due(Resolved, at(4), unproven(&at(3))), "nobody will see it again");
    assert!(is_due(Active, at(3), denied()), "the connection says when it may ask again");
}

/// Between two tries a question can wait for a busy server, and a try can end without any answer. Otherwise both would start
/// the count anew, and a server that never shows its run would be asked for as long as the trouble goes on.
#[test]
fn an_answer_that_did_not_count_is_remembered_whatever_the_question_waits_for_next() {
    let hidden = UnplacedAnswer::new("sqlserver_start_time", None).needs("##MS_ServerStateReader##");
    let unproven = |before| Issue::Refused { refusal: SourceRefusal::unproven_run(&hidden, &at(3), before) };
    let busy = Issue::PutOff { load: PressureReading::without_sample(MeasurementScope::Server, None) };
    let focus = Asked::new(Question::Live);
    let mut asked = stages(vec![(focus.clone(), State::Refused { issue: unproven(0) })]);
    let waits = [State::Deferred { issue: busy.clone() }, State::Deferred { issue: Issue::Queued }];
    let fails = [State::Collecting, State::Refused { issue: unread() }, State::Deferred { issue: busy }];
    for state in waits.into_iter().chain(fails) {
        let before = asked.clone();
        asked.transition(&focus, state.clone(), Active).unwrap();
        assert!(before.accepts_transition(&asked, Active), "{state:?}");
        assert_eq!(asked.get_focus(&focus).unwrap().unproven_try(), Some(&unproven(0)), "{state:?}");
        for (last_seen_at, is_due) in [(at(3), false), (at(4), !matches!(state, State::Collecting))] {
            let history = HistoryOf::<Episode> { source_reads: asked.clone(), last_seen_at, ..incident(Signal::Waits) };
            let episode = Episode(history);
            let progress = ReadProgress::<Asked, Answer> { question: EpisodeQuestion::Primary, episode: &episode };
            assert_eq!(progress.needs_admission(&focus), is_due, "{state:?}");
        }
    }
    let state = asked.get_focus(&focus).unwrap().state.clone();
    let forgotten = stages(vec![(focus.clone(), state)]);
    assert!(!asked.accepts_transition(&forgotten, Active), "nobody may lose the count");
    // The next answer that doesn't count replaces it, and one that does ends it.
    for state in [State::Refused { issue: unproven(1) }, answered(false)] {
        let mut next = asked.clone();
        next.transition(&focus, State::Collecting, Active).unwrap();
        next.transition(&focus, state.clone(), Active).unwrap();
        let next = next.get_focus(&focus).unwrap();
        assert_eq!((&next.last_try, next.unproven_try()), (&None, state.issue()), "{state:?}");
    }
    let over = unobserved(&HistoryOf::<Episode> { source_reads: asked, ..incident(Signal::Waits) });
    assert!(over.source_reads.is_valid() && over.source_reads.get_focus(&focus).unwrap().last_try.is_none());
}

/// Nothing else is worth remembering, and the next answer that doesn't count takes the place of the last one.
#[test]
fn a_question_that_waits_remembers_only_an_answer_that_did_not_count() {
    let hidden = UnplacedAnswer::new("sqlserver_start_time", None).needs("##MS_ServerStateReader##");
    let unproven = Issue::Refused { refusal: SourceRefusal::unproven_run(&hidden, &at(3), 0) };
    let is_valid = |issue: Issue, last: &Issue| {
        let waits = SourceReadStage::new(Asked::new(Question::Live), State::Refused { issue });
        SourceReadStage { last_try: Some(last.clone()), ..waits }.is_valid()
    };
    assert!(is_valid(unread(), &unproven));
    assert!(!is_valid(unread(), &denied()) && !is_valid(unproven.clone(), &unproven));
}

/// The questions of an incident with this state.
fn stages(asked: Vec<(Asked, State)>) -> SourceReadStages<Asked, Answer> {
    let stages = asked.into_iter().map(|(focus, state)| SourceReadStage::new(focus, state));
    SourceReadStages::from_stages(stages.collect()).unwrap()
}

fn answered(request_was_gone: bool) -> State {
    State::Answered { answer: Box::new(Answer::new(request_was_gone)) }
}

/// Otherwise the server is asked twice about the same trouble, or an incident stays without an answer because its first
/// request was too short.
#[test]
fn the_next_request_is_asked_about_only_if_the_question_about_the_first_came_too_late() {
    let first = || Asked::about(Question::Recorded, "first");
    let next = Asked::about(Question::Recorded, "second");
    for (state, may_ask) in
        [(State::Pending, false), (State::Collecting, false), (answered(false), false), (answered(true), true)]
    {
        let mut asked = stages(vec![(first(), state.clone())]);
        assert_eq!(asked.needs_admission(&next, Active), may_ask, "{state:?}");
        assert_eq!(asked.enroll(SourceReadStage::new(next.clone(), State::Pending), Active).is_ok(), may_ask);
        assert_eq!((asked.len(), asked.get_focus(&next).is_some()), (1, may_ask), "it takes the place of the first");
    }
    let other = Asked::about(Question::Live, "second");
    assert!(
        stages(vec![(first(), answered(false))]).needs_admission(&other, Active),
        "another question has its own place"
    );
}

/// Otherwise an incident loses an answer that somebody could read before.
#[test]
fn a_question_disappears_only_if_it_came_too_late_and_the_next_request_takes_its_place() {
    let first =
        |request_was_gone| stages(vec![(Asked::about(Question::Recorded, "first"), answered(request_was_gone))]);
    let pending = |question| stages(vec![(Asked::about(question, "second"), State::Pending)]);
    let becomes = |before: &SourceReadStages<Asked, Answer>, next| before.accepts_transition(&next, Active);
    assert!(becomes(&first(true), pending(Question::Recorded)));
    assert!(!becomes(&first(false), pending(Question::Recorded)), "its answer says something");
    assert!(!becomes(&first(true), pending(Question::Live)), "another question takes no place");
    assert!(!becomes(&first(true), stages(vec![])), "nobody asks about the next request");
}

/// Two incidents can be about the same request, and the server is asked once for both.
#[test]
fn a_question_takes_over_the_answer_that_another_incident_got() {
    let live = || Asked::new(Question::Live);
    let one = |focus: Asked, state: State| stages(vec![(focus, state)]);
    let asked = one(live(), answered(false));
    let open = one(live(), State::Pending);
    let taken = open.answered_by(&asked, Active).unwrap();
    assert_eq!(taken.get_focus(&live()).unwrap().asked_as.as_deref(), Some(&live()));
    assert!(open.accepts_transition(&taken, Active));
    let collecting = one(live(), State::Collecting);
    assert!(collecting.answered_by(&asked, Active).is_none(), "its own read is on the way");
    assert!(!collecting.accepts_transition(&taken, Active));
    assert!(open.answered_by(&asked, Resolved).is_none(), "nobody can ask about the end of it any more");
    assert!(!open.accepts_transition(&taken, Resolved));
    assert!(open.answered_by(&taken, Active).is_none(), "only who asked hands an answer on");
    assert!(one(Asked::new(Question::Recorded), State::Pending).answered_by(&asked, Active).is_none());

    let valid = |change: fn(&mut SourceReadStage<Asked, Answer>)| {
        let mut stage = taken.get_focus(&live()).unwrap().clone();
        change(&mut stage);
        stage.is_valid()
    };
    assert!(valid(|_| {}));
    assert!(!valid(|stage| stage.state = State::Pending), "it says who asked, and there is no answer");
    assert!(!valid(|stage| stage.focus.1.source_scope_id.clear()));
    assert!(!valid(|stage| stage.asked_as = Some(Box::new(Asked::new(Question::Recorded)))));
    assert!(!valid(|stage| {
        let SourceReadStageState::Answered { answer } = &mut stage.state else { unreachable!() };
        answer.fits = false;
    }));
}

/// A question that nobody had asked yet begins open, or with the answer that another incident got.
#[test]
fn a_new_question_of_an_incident_has_no_answer_of_its_own() {
    let live = || Asked::new(Question::Live);
    let none = SourceReadStages::<Asked, Answer>::new();
    let open = stages(vec![(live(), State::Pending)]);
    let taken = open.answered_by(&stages(vec![(live(), answered(false))]), Active).unwrap();
    assert!(none.accepts_transition(&open, Active) && none.accepts_transition(&taken, Active));
    assert!(!none.accepts_transition(&open, Resolved), "only a live one can be asked about this");
    for state in [State::Collecting, answered(false)] {
        assert!(!none.accepts_transition(&stages(vec![(live(), state.clone())]), Active), "{state:?}");
    }
    let mut broken = live();
    broken.1.source_scope_id.clear();
    assert!(none.needs_admission(&live(), Active) && !none.needs_admission(&broken, Active));
}

/// The journal repeats an outcome after a restart. If it said something else than the question, one of the two would be lost.
#[test]
fn a_question_records_exactly_the_outcome_that_it_had() {
    use crate::diagnostic_revision::DiagnosticInvestigationOutcome as Outcome;
    let captured = |observation| Outcome::Captured { capture: evidence(observation).capture_ref(), found: None };
    let states = [
        State::Pending,
        State::Collecting,
        State::Stopped { issue: denied() },
        State::Refused { issue: denied() },
        answered(false),
    ];
    let records = |outcome: Outcome| {
        let of =
            |state: &State| SourceReadStage::new(Asked::new(Question::Live), state.clone()).records_outcome(&outcome);
        states.iter().map(of).collect::<Vec<_>>()
    };
    assert_eq!(records(Outcome::Admitted), [false, true, false, false, false]);
    assert_eq!(records(Outcome::Stopped { issue: denied() }), [false, false, true, false, false]);
    assert_eq!(records(Outcome::Refused { issue: denied() }), [false, false, false, true, false]);
    assert_eq!(records(captured("answer")), [false, false, false, false, true]);
    for other in [Outcome::Stopped { issue: unread() }, Outcome::Refused { issue: unread() }, captured("another")] {
        assert_eq!(records(other.clone()), [false; 5], "{other:?}");
    }
}

/// A reader is told of a question only when it has something new.
#[test]
fn a_question_says_the_same_until_it_has_another_answer() {
    let stage = |question, state| SourceReadStage::new(Asked::new(question), state);
    let same = |one: State, next: State| stage(Question::Live, one).says_the_same(&stage(Question::Live, next));
    assert!(same(State::Pending, State::Collecting) && same(answered(false), answered(false)));
    assert!(!same(State::Collecting, answered(false)) && !same(answered(false), answered(true)));
    assert!(!same(State::Pending, State::Refused { issue: denied() }), "why it waits is news");
    let other = stage(Question::Recorded, State::Pending);
    assert!(!stage(Question::Live, State::Pending).says_the_same(&other));
}

/// The collector keeps the originals of an incident for as long as an answer about them can still arrive.
#[test]
fn an_incident_awaits_the_answers_that_are_on_the_way() {
    let waits =
        |analysis, state| HistoryOf::<Episode> { analysis, ..asking([State::Recovered, state]) }.awaits_answer();
    assert!(!waits(Status::Pending, State::Pending) && !waits(Status::Analyzed, answered(false)));
    assert!(waits(Status::Collecting, State::Pending) && waits(Status::Analyzed, State::Collecting));
}

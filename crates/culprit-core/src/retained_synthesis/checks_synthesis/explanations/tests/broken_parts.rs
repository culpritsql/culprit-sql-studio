//! One capture of an incident can't be used, and all the others can.
use super::{
    super::{
        super::incidents::tests::{answered, hour, later, saved, text, versions},
        IncidentExplanations,
    },
    blocking::{activity, idle_transaction, opened, poll_at},
};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::{EarlierAnalyses, EarlierAnswers};
use crate::telemetry::{
    DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticReport, DiagnosticSignal, TelemetryRecord,
};
use culprit_checks::case::{CasePart, JudgedExplanation};
use culprit_model::{
    Counter, derived_diagnosis::DerivedParticipantRole, error_detail::DeliveryProblem, i18n::MessageValue,
    ledger::EarlierPages, message,
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityCondition, ActivityWaitOwner, DiagnosticEvidenceRef, DiagnosticRecoveryProof,
    blocking::WaitHead,
    derived_diagnosis::participants::DerivedParticipant,
    diagnostic_revision::{CountedAround, KeptAnswer},
};

type Refer = fn(&mut DiagnosticEpisode, DiagnosticEvidenceRef);

/// How an incident refers to a capture that only this part rests on. A new part doesn't compile until it has a line here.
/// `None` where another test has the capture that it takes.
fn refer(part: CasePart) -> Option<Refer> {
    Some(match part {
        CasePart::Opening => |episode, row| episode.first = row,
        CasePart::SeenLater => |episode, row| episode.latest = row,
        CasePart::Report => |episode, observation| {
            episode.report = Some(DiagnosticReport::CurrentRequestWork { observation });
        },
        CasePart::StatementText => |episode, text| {
            episode.report = Some(DiagnosticReport::OriginalObservation {
                observation: episode.first.clone(),
                compared_with: None,
                peers: Vec::new(),
                left_out: 0,
                definitions: vec![text],
                verdict: None,
            });
        },
        CasePart::ChainAnswer => |episode, row| {
            let capture = row.capture_ref();
            episode.answers.push(KeptAnswer { capture, adds: Vec::new(), has_text_of_a_blocker: false });
        },
        CasePart::QueryHistory => |episode, row| episode.query_history = Some(row.capture_ref()),
        CasePart::CountedAround => |episode, row| {
            let capture = row.capture_ref();
            episode.counted_around = Some(CountedAround { before: capture.clone(), after: capture });
        },
        CasePart::End => |episode, row| {
            episode.recovery = Some(DiagnosticRecoveryProof::CompleteScope { capture: row.capture_ref() });
        },
        CasePart::Other => |_, _| {},
        // `an_earlier_answer_outlives_the_loss_of_its_capture_and_not_what_was_wrong_in_it`
        CasePart::EarlierAnswer => return None,
        // In Workspace: `tempdb_answer_cannot_promote_an_unchecked_or_missing_request…`
        CasePart::LaterAnswer(_) => return None,
        // In Workspace: `a_broken_read_of_the_log_costs_the_incident_only_what_that_one_knew`
        CasePart::Log => return None,
        // `what_the_nodes_had_left_outlives_the_loss_of_its_read_and_not_what_was_wrong_in_it`
        CasePart::Machines { .. } => return None,
        // `a_deadlock_whose_read_can_not_be_used_does_not_say_how_often_it_came_back`
        CasePart::Pattern => return None,
    })
}

/// The answer is the one that would be there without this capture, and it names what is missing.
#[tokio::test]
async fn a_capture_that_can_not_be_used_costs_only_the_part_that_rests_on_it() {
    let (first, read) =
        (idle_transaction(true).await, poll_at(Some((2, "2020-01-01T12:05:00.000100000Z")), true, |_| {}));
    let read = read.await;
    let (first, read) = (first.verified_original().unwrap(), read.verified_original().unwrap());
    let (captures, without) = ([&first, &read], [&first]);
    let whole = opened(&first, 0, activity(ActivityCondition::Blocked));
    let roster = culprit_portable_roster::builtin_roster();
    let broken = read.reference(0).unwrap();
    let mut seen = 0;
    for part in [
        CasePart::EarlierAnswer,
        CasePart::ChainAnswer,
        CasePart::Opening,
        CasePart::Report,
        CasePart::StatementText,
        CasePart::LaterAnswer(|why| message!("view.secondary_recovery.without_answer", why = why)),
        CasePart::Log,
        CasePart::Machines { read_at: "2020-01-01T12:00:01Z" },
        CasePart::Pattern,
        CasePart::QueryHistory,
        CasePart::CountedAround,
        CasePart::SeenLater,
        CasePart::End,
        CasePart::Other,
    ] {
        let Some(refer) = refer(part) else { continue };
        let mut episode = whole.clone();
        refer(&mut episode, broken.clone());
        let refused = [(broken.capture.clone(), DeliveryProblem::Integrity.error())].into();
        let explanations = IncidentExplanations::new(&captures).refusing(refused);
        let (mut said, refused) = explanations.from_what_is_usable(&episode, &roster).unwrap();
        let [reason] = refused.as_slice() else { panic!("{part:?}: {refused:?}") };
        let heads = said.explanation.participants.entries.iter();
        let heads = heads.filter(|one| one.is(DerivedParticipantRole::HeadBlocker)).map(DerivedParticipant::id);
        assert_eq!(heads.collect::<Vec<_>>(), ["64"], "{part:?}: whoever is responsible stays");
        let limits = &mut said.explanation.limitations;
        let all = limits.len();
        limits.retain(|limit| *limit != part.missing(reason));
        assert_eq!(limits.len() + 1, all, "{part:?} is named once");

        let explanations = IncidentExplanations::new(&without);
        let (gone, refused) = explanations.from_what_is_usable(&episode, &roster).unwrap();
        assert!(refused.is_empty(), "{part:?}: {refused:?}");
        assert_eq!(said, gone, "{part:?}");
        seen += 1;
    }
    assert_eq!(seen, 9);
}

const FIVE_MINUTES_LATER: &str = "2020-01-01T12:05:00.000100000Z";

/// Whoever is at the end of the wait, and whether the answer says that it begins with the poll five minutes later.
fn heads_and_a_later_beginning(answer: &JudgedExplanation) -> (Vec<&str>, bool) {
    let heads = answer.explanation.participants.entries.iter();
    let heads = heads.filter(|one| one.is(DerivedParticipantRole::HeadBlocker)).map(DerivedParticipant::id);
    let at = MessageValue::Timestamp(FIVE_MINUTES_LATER.into());
    (heads.collect(), answer.explanation.limitations.contains(&message!("view.case.limit.begins_later", at = at)))
}

/// Whether the first poll can be used decides with which one an answer begins, and never whom it names. Whoever holds up
/// the request five minutes later needn't be the one who did it first.
#[tokio::test]
async fn an_answer_begins_with_a_later_poll_only_if_nobody_can_use_the_first_one() {
    let first = poll_at(None, false, |row| {
        if let Some(wait) = &mut row.wait {
            wait.owners.clear();
            row.blocking_status = ActivityBlockingStatus::Unknown;
        }
    });
    let second = poll_at(Some((2, FIVE_MINUTES_LATER)), false, |_| {});
    let third = poll_at(Some((3, "2020-01-01T12:20:00.000100000Z")), false, |_| {});
    let polls = [first.await, second.await, third.await];
    let [first, second, third] = polls.each_ref().map(|poll| poll.verified_original().unwrap());
    let mut episode = opened(&first, 0, activity(ActivityCondition::Blocked));
    episode.latest = second.reference(0).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let is_from = |answer: &JudgedExplanation, poll: &NativeProjection<'_>| {
        answer.explanation.participants.evidence().all(|seen| seen.capture == *poll.capture())
    };

    // It was read, and it says only who waited. That stands, and the later poll says how long the wait went on.
    let (both, only_later) = ([&first, &second], [&second]);
    let (whole, refused) = IncidentExplanations::new(&both).from_what_is_usable(&episode, &roster).unwrap();
    assert!(refused.is_empty(), "{refused:?}");
    assert_eq!(heads_and_a_later_beginning(&whole), (vec![], false));
    assert!(!whole.explanation.participants.entries.is_empty() && is_from(&whole, &first));

    // It is damaged, or nobody has it.
    let damaged = [(first.capture().clone(), DeliveryProblem::Integrity.error())].into();
    let damaged = IncidentExplanations::new(&both).refusing(damaged);
    for (explanations, reasons) in [(damaged, 1), (IncidentExplanations::new(&only_later), 0)] {
        let (said, refused) = explanations.from_what_is_usable(&episode, &roster).unwrap();
        assert_eq!(refused.len(), reasons);
        assert_eq!(heads_and_a_later_beginning(&said), (vec!["64"], true));
        assert!(refused.iter().all(|why| said.explanation.limitations.contains(&CasePart::Opening.missing(why))));
        assert!(is_from(&said, &second));
    }

    // The next version of the incident has only its last poll. It begins like the answer before it.
    let begun_later = answered(&[&second], &episode, &EarlierAnswers::default());
    let mut next = later(&episode);
    next.latest = third.reference(0).unwrap();
    for (before, expected, poll) in [(whole, (vec![], false), &first), (begun_later, (vec!["64"], true), &second)] {
        let answer = answered(&[&third], &next, &saved(before, &episode));
        assert_eq!(heads_and_a_later_beginning(&answer), expected);
        assert!(is_from(&answer, poll));
    }
}

/// Several requests wait behind session 64, and the last poll shows the incident with another one of them. It says how long
/// the waits went on, and who held them up if nobody has the first poll. An incident about one request has only that one.
#[tokio::test]
async fn a_later_poll_tells_about_an_incident_with_any_request_that_can_show_it() {
    let first = idle_transaction(true).await;
    let second = poll_at(Some((2, FIVE_MINUTES_LATER)), true, |row| {
        if let Some(wait) = &mut row.wait {
            wait.elapsed_ms = Some(Counter::new(340_000));
        }
    });
    let second = second.await;
    let [first, second] = [&first, &second].map(|poll| poll.verified_original().unwrap());
    let TelemetryRecord::Activity(holder) = &first.records()[2].row().record else { panic!("expected activity") };
    let (id, generation) = (holder.key.session.id.clone(), Some(holder.key.session.generation.clone()));
    let head = Some(WaitHead { owner: ActivityWaitOwner::Session { id, generation }, transaction: None });
    let mut behind_one = opened(&first, 0, |key| DiagnosticSignal::LockWait { key, head });
    behind_one.latest = second.reference(1).unwrap();
    assert_ne!(behind_one.latest.native_key, behind_one.first.native_key);

    let roster = culprit_portable_roster::builtin_roster();
    let longest = |said: &JudgedExplanation| said.verdict.impact.waiting.as_ref().unwrap().longest_ms;
    let (both, only_later) = ([&first, &second], [&second]);
    for (captures, begins_later) in [(both.as_slice(), false), (only_later.as_slice(), true)] {
        let (said, refused) = IncidentExplanations::new(captures).from_what_is_usable(&behind_one, &roster).unwrap();
        assert!(refused.is_empty(), "{refused:?}");
        assert_eq!(heads_and_a_later_beginning(&said), (vec!["64"], begins_later));
        assert_eq!(longest(&said), Some(Counter::new(340_000)));
    }

    let mut about_one = opened(&first, 0, activity(ActivityCondition::Blocked));
    about_one.latest = second.reference(1).unwrap();
    let (said, refused) = IncidentExplanations::new(&both).from_what_is_usable(&about_one, &roster).unwrap();
    let [reason] = refused.as_slice() else { panic!("{refused:?}") };
    assert!(said.explanation.limitations.contains(&CasePart::SeenLater.missing(reason)));
    assert_eq!(longest(&said), Some(Counter::new(40_000)));
}

/// The incident is found by the hour that showed it last. Without that one it has none, and everything else stays: what the
/// answer from the hour before had found out too.
#[tokio::test]
async fn an_incident_whose_last_hour_can_not_be_used_has_none_and_keeps_the_rest() {
    let hours = [hour(1, text()).await, hour(2, text()).await];
    let [first, last] = hours.each_ref().map(|hour| hour.verified_original().unwrap());
    let versions = versions(&[&first, &last]);
    let episode = versions.last().unwrap();
    assert_eq!((&episode.first.capture, &episode.latest.capture), (first.capture(), last.capture()));
    let roster = culprit_portable_roster::builtin_roster();
    let (both, one) = ([&first, &last], [&first]);
    let nothing = EarlierAnswers::default();
    let before = saved(answered(&one, &versions[0], &nothing), &versions[0]);
    let after = || EarlierAnalyses { answers: Some(&before), ..EarlierAnalyses::default() };
    let whole = IncidentExplanations::new(&both).after(after()).explain(episode, &roster, None).unwrap();
    assert_eq!(whole.interval.as_ref().map(|hour| hour.native_id.as_str()), Some("8"));

    let refused = [(last.capture().clone(), DeliveryProblem::Integrity.error())].into();
    let without = IncidentExplanations::new(&both).after(after()).refusing(refused);
    let mut without = without.explain(episode, &roster, None).unwrap();
    let [reason] = without.refused.as_slice() else { panic!("{:?}", without.refused) };
    assert_eq!(without.interval, None);
    let limits = &mut without.explained.explanation.limitations;
    for part in [CasePart::Report, CasePart::SeenLater] {
        let all = limits.len();
        limits.retain(|limit| *limit != part.missing(reason));
        assert_eq!(limits.len() + 1, all, "{part:?} rests on it, and is named once");
    }
    let gone = IncidentExplanations::new(&one).after(after()).explain(episode, &roster, None).unwrap();
    let named = &gone.explained.explanation.participants.entries;
    assert_eq!(named.len(), 1, "the statement that the answer from the hour before had named: {named:?}");
    assert_eq!(without.explained, gone.explained);
}

/// Its hours are here, and nobody can say which deadlock to look for in them.
#[tokio::test]
async fn a_deadlock_whose_read_can_not_be_used_does_not_say_how_often_it_came_back() {
    let read = idle_transaction(true).await;
    let read = read.verified_original().unwrap();
    let captures = [&read];
    let mut episode = opened(&read, 0, activity(ActivityCondition::Blocked));
    let (condition, native_key) = (DiagnosticOriginalCondition::DeadlockEvent, episode.first.native_key.clone());
    episode.signal = DiagnosticSignal::OriginalObservation { condition, native_key };
    let reason = DeliveryProblem::Integrity.error();
    let hours = EarlierPages::default();
    let explanations = IncidentExplanations::new(&captures)
        .after(EarlierAnalyses { hours: Some(&hours), ..EarlierAnalyses::default() })
        .refusing([(episode.first.capture.clone(), reason.clone())].into());
    let roster = culprit_portable_roster::builtin_roster();
    let (said, refused) = explanations.from_what_is_usable(&episode, &roster).unwrap();
    assert_eq!(refused.len(), 1, "one capture is broken, and two parts rest on it: {refused:?}");
    let limits = &said.explanation.limitations;
    assert!([CasePart::Opening, CasePart::Pattern].iter().all(|part| limits.contains(&part.missing(&reason))));
}

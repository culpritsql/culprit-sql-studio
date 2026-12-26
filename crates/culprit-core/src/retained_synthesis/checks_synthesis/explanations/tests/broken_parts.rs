//! One capture of an incident can't be used, and all the others can.
use super::{
    super::{
        super::incidents::tests::{hour, text, versions},
        IncidentExplanations,
    },
    blocking::{activity, idle_transaction, opened, poll_at},
};
use crate::retained_synthesis::EarlierAnalyses;
use crate::telemetry::{DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticReport, DiagnosticSignal};
use culprit_checks::case::CasePart;
use culprit_model::{
    derived_diagnosis::DerivedParticipantRole, error_detail::DeliveryProblem, ledger::EarlierPages, message,
};
use culprit_protocol::{
    ActivityCondition, DiagnosticEvidenceRef, DiagnosticRecoveryProof,
    derived_diagnosis::participants::DerivedParticipant, diagnostic_revision::KeptAnswer,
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
        CasePart::Machines => return None,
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
        CasePart::Machines,
        CasePart::Pattern,
        CasePart::QueryHistory,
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
    assert_eq!(seen, 8);
}

/// The incident is found by the hour that showed it last. Without that one it has none, and everything else stays.
#[tokio::test]
async fn an_incident_whose_last_hour_can_not_be_used_has_none_and_keeps_the_rest() {
    let hours = [hour(1, text()).await, hour(2, text()).await];
    let [first, last] = hours.each_ref().map(|hour| hour.verified_original().unwrap());
    let versions = versions(&[&first, &last]);
    let episode = versions.last().unwrap();
    assert_eq!((&episode.first.capture, &episode.latest.capture), (first.capture(), last.capture()));
    let roster = culprit_portable_roster::builtin_roster();
    let (both, one) = ([&first, &last], [&first]);
    let whole = IncidentExplanations::new(&both).explain(episode, &roster, None).unwrap();
    assert_eq!(whole.interval.as_ref().map(|hour| hour.native_id.as_str()), Some("8"));

    let refused = [(last.capture().clone(), DeliveryProblem::Integrity.error())].into();
    let without = IncidentExplanations::new(&both).refusing(refused);
    let mut without = without.explain(episode, &roster, None).unwrap();
    let [reason] = without.refused.as_slice() else { panic!("{:?}", without.refused) };
    assert_eq!(without.interval, None);
    let limits = &mut without.explained.explanation.limitations;
    let all = limits.len();
    limits.retain(|limit| *limit != CasePart::SeenLater.missing(reason));
    assert_eq!(limits.len() + 1, all, "it is named once");
    let gone = IncidentExplanations::new(&one).explain(episode, &roster, None).unwrap();
    assert!(!gone.explained.explanation.participants.entries.is_empty());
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

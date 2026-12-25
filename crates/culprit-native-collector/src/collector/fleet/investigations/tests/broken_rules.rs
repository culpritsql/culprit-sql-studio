//! What the collector writes about one incident can break a rule at twelve places. Each of them costs this incident a
//! step, and its server and the other servers are read as if nothing had happened.

use super::{
    support::Harness,
    three_servers::{self, is_in_time, polls_of},
};
use crate::collector::{
    diagnostics::Planted,
    fleet::{
        FleetJournal,
        investigations::FOCUSED_COOLDOWN_SECONDS,
        schedule::{Scheduler, Work, focused_job},
        scheduler::{FocusEnrollment, Outcome},
    },
};
use culprit_core::telemetry::*;
use culprit_model::{Counter, error_detail::CollectionStop};
use culprit_protocol::{
    CollectionBudget, DiagnosisRefusal, SourceWorkState, collector_fleet::DiagnosticAnalysisIssue, lost_read::ReadEnd,
};
use std::{sync::atomic::Ordering, time::Duration};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    WhyNobodyAsks,
    ThatItIsAsked,
    SavedQuestion,
    QueuedQuestion,
    SavedResult,
    PlannedQuestion,
    PlannedBudget,
    ReceiptOfAFailure,
    ReceiptOfAnAnswer,
    Diagnosis,
    AnswerToSomethingElse,
    AnswerAboutAnotherRecord,
}
use Place::*;

const PLANTED: &str = "diagnostic.commit.planted";
const PLACES: [(Place, &str); 12] = [
    (WhyNobodyAsks, PLANTED),
    (ThatItIsAsked, PLANTED),
    (SavedQuestion, "investigation.question.other_record"),
    (QueuedQuestion, "diagnostic.pin.planted"),
    (SavedResult, "investigation.result.other_question"),
    (PlannedQuestion, "investigation.catalog"),
    (PlannedBudget, "investigation.budget"),
    (ReceiptOfAFailure, PLANTED),
    (ReceiptOfAnAnswer, PLANTED),
    (Diagnosis, PLANTED),
    (AnswerToSomethingElse, "investigation.answer.other_request"),
    (AnswerAboutAnotherRecord, "diagnostic.answer.planted"),
];

/// Whether this change is what the incident can't take at this place.
fn breaks(place: Place, change: &DiagnosticRevision) -> bool {
    let event = change.investigation.as_deref();
    match place {
        WhyNobodyAsks => event.is_none() && change.episode.issue == Some(DiagnosticAnalysisIssue::CostUnqualified),
        ThatItIsAsked => event.is_some_and(|event| event.source_work == SourceWorkState::NotStarted),
        ReceiptOfAFailure | ReceiptOfAnAnswer => event.is_some_and(|event| event.attempt.is_some()),
        // The answer says that the request is gone.
        Diagnosis => event.is_none() && change.episode.issue == Some(DiagnosticAnalysisIssue::NativeContextGone),
        _ => false,
    }
}

/// An earlier run of the collector has left this question behind.
async fn save_question(harness: &mut Harness, journal: &FleetJournal, place: Place) {
    let (wall, mut now) = (chrono::Utc::now(), Duration::ZERO);
    let mut scheduler = Scheduler::new(&harness.inventory, "one").unwrap();
    let state = scheduler.initial_state(now, wall).unwrap();
    scheduler.persisted(journal.initialize_scheduler(state).await.unwrap()).unwrap();
    let mut intent = harness.prepare(&CancellationToken::new()).await.unwrap().pop().unwrap().intent;
    if place == SavedQuestion {
        intent.focus.activity_participant_mut().unwrap().original.elapsed_ms = Some(Counter::new(90_001));
    }
    let job = focused_job(&intent, &harness.inventory.targets[0], FOCUSED_COOLDOWN_SECONDS, None, false).unwrap();
    let another = intent.focus.parent().capture_ref();
    let FocusEnrollment::Enqueued(update) = scheduler.enqueue_focus(job, now, wall).unwrap() else { panic!() };
    scheduler.persisted(journal.enqueue_focused(intent, *update).await.unwrap()).unwrap();
    if place == SavedQuestion {
        return;
    }
    loop {
        let Some(work) = scheduler.take(now).unwrap() else {
            now += scheduler.wait(now);
            continue;
        };
        let update = scheduler.admission_checkpoint(now, wall).unwrap();
        scheduler.persisted(journal.update_scheduler(update).await.unwrap()).unwrap();
        let is_question = matches!(work, Work::Focused(_));
        let outcome =
            if is_question { Outcome::FocusedComplete { result: another.clone() } } else { Outcome::Complete };
        scheduler.finish(now, outcome).unwrap();
        let update = scheduler.completion_checkpoint(now, wall).unwrap();
        scheduler.persisted(journal.update_scheduler(update).await.unwrap()).unwrap();
        if is_question {
            return;
        }
    }
}

#[tokio::test]
async fn whatever_breaks_a_rule_about_one_incident_costs_only_this_step() {
    for (place, rule) in PLACES {
        let mut harness = Harness::new(1).await;
        harness.plant(move |change| breaks(place, change).then_some(Planted::BrokenRule)).await;
        let backend = &mut harness.backend;
        match place {
            WhyNobodyAsks => backend.accept = false,
            PlannedQuestion => {
                let RecipeAdmission::Measured(receipt) = &mut backend.recipe.admission else { panic!() };
                receipt.selector = RecipeSelector::Focused(FocusedRecipeKind::Blocking);
                assert!(!backend.recipe.is_valid());
            }
            PlannedBudget => backend.followup_budget = Some(CollectionBudget { max_queries: 0, ..Default::default() }),
            ReceiptOfAFailure => backend.focus_failure = Some(CollectionStop::CancellationUnconfirmed),
            QueuedQuestion => {
                let plant = || {
                    |files: &mut crate::collector::outbox::Files| {
                        files.refuses_questions = true;
                        Ok(())
                    }
                };
                harness.outbox.files.run(plant).await.unwrap();
            }
            AnswerToSomethingElse => backend.mixes_up = Some(|answer| answer.request.budget.max_queries += 1),
            AnswerAboutAnotherRecord => harness.refuse_answers().await,
            _ => {}
        }
        let journal = three_servers::open(&mut harness).await;
        if matches!(place, SavedQuestion | SavedResult) {
            save_question(&mut harness, &journal, place).await;
        }
        let opened = harness.backend.calls.opened.load(Ordering::SeqCst);
        // The third question comes about seven minutes after the read was lost.
        let answers = [ReadEnd::Running, ReadEnd::Running, ReadEnd::Ended];
        let answers = if place == ReceiptOfAFailure { &answers[..] } else { &[] };
        let (reads, holds) = three_servers::run(&mut harness, &journal, answers).await;

        for connection in ["second", "third"] {
            assert!(is_in_time(&polls_of(&reads, connection)), "{place:?} {connection}: {reads:?}");
        }
        let own = polls_of(&reads, "saved-source");
        assert_eq!(is_in_time(&own), place != ReceiptOfAFailure, "{place:?}: {reads:?}");
        assert_eq!(holds.is_empty(), place != ReceiptOfAFailure, "{place:?}: {holds:?}");
        assert!(harness.backend.calls.opened.load(Ordering::SeqCst) > opened);

        let refusals = harness.outbox.delivery().newest_refusals();
        assert!(refusals.keys().all(|(connection, _)| connection == "saved-source"), "{place:?}: {refusals:?}");
        let named = refusals.iter().filter(|((_, refusal), _)| refusal.rule() == Some(rule)).collect::<Vec<_>>();
        let [((_, refusal), samples)] = named[..] else { panic!("{place:?}: {refusals:?}") };
        assert_eq!(refusal.loses_sample(), matches!(place, Diagnosis | AnswerAboutAnotherRecord), "{place:?}");
        let is_planned = rule != PLANTED;
        assert!(!is_planned || *samples <= own.len() as u64, "{place:?} isn't tried again in each round: {refusals:?}");

        let questions = reads.iter().filter(|read| read.is_question).map(|read| read.at).collect::<Vec<_>>();
        let rest = Duration::from_secs(u64::from(FOCUSED_COOLDOWN_SECONDS));
        assert!(questions.windows(2).all(|pair| pair[1] - pair[0] >= rest), "{place:?}: {questions:?}");
        if matches!(place, AnswerToSomethingElse | AnswerAboutAnotherRecord) {
            assert_eq!(questions.len(), 1, "{place:?}: the question is over");
            let page = harness.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
            let incidents = page.checkpoints.iter().flat_map(|checkpoint| &checkpoint.episodes).collect::<Vec<_>>();
            let said = incidents.iter().map(|incident| incident.issue.clone()).collect::<Vec<_>>();
            assert_eq!(said, [Some(DiagnosticAnalysisIssue::EvidenceUnavailable)], "{place:?}");
        }
    }
}

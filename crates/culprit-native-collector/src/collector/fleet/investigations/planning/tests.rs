use super::super::tests::support::*;
use super::*;
use crate::collector::diagnostics::{DiagnosticPolicies, drain_pending};
use crate::collector::{
    fleet::{schedule::Scheduler, scheduler::FocusEnrollment},
    outbox::pass,
};
use culprit_admission::disk::slow::{self, Disk};
use culprit_model::plan::digest;
use culprit_protocol::{ActivityBlockingStatus, CollectionBudget};
use std::{sync::atomic::Ordering, time::Duration};
use tokio_util::sync::CancellationToken;
mod optional_evidence;
mod primary_and_followup;
mod task_holders;
mod writers;

/// What a round goes through for this incident.
fn roster(episode: &DiagnosticEpisode) -> Vec<EpisodeQuestion<'_>> {
    let (primary, too_many) = within_room(episode.primary_questions());
    assert!(too_many.is_none(), "no engine names more than there is room for");
    possible_questions(episode, primary)
}

#[test]
fn an_engine_that_names_more_questions_than_an_incident_has_room_for_loses_the_last_ones_and_says_so() {
    let named = [FocusedRecipeKind::Blocking, FocusedRecipeKind::CurrentRequestWork, FocusedRecipeKind::Blocking];
    let named = named.map(RecipeSelector::Focused);
    let (asked, too_many) = within_room(named[..2].to_vec());
    assert!(asked == named[..2] && too_many.is_none());
    let (asked, too_many) = within_room(named.to_vec());
    assert_eq!(asked, named[..2]);
    assert!(rule_of(&too_many.unwrap()).contains("investigation.primary_questions"));
}

#[tokio::test]
async fn sealed_original_and_cost_evidence_prepare_one_verified_candidate_without_native_work() {
    let mut harness = Harness::new(1).await;
    let candidates = harness.prepare(&CancellationToken::new()).await.unwrap();
    assert_eq!(candidates.len(), 1);
    let candidate = &candidates[0];
    assert!(candidate.intent.is_valid());
    assert!(crate::collector::fleet::schedule::matches_intent(&candidate.job, &candidate.intent));
    assert_eq!(candidate.job.cooldown_seconds, 60);
    assert_eq!(candidate.route_revision, harness.backend.revision);
    assert_eq!(harness.backend.verified.load(Ordering::SeqCst), 1);
    assert_eq!(harness.backend.calls.captured.load(Ordering::SeqCst), 0);
    assert_eq!(harness.backend.calls.opened.load(Ordering::SeqCst), 0);
    assert!(harness.journal.focused_intents().await.unwrap().is_empty(), "preparation never enrolls work");
}

#[tokio::test]
async fn a_native_lock_wait_without_duration_selects_its_question_but_unqualified_cost_cannot_open_or_enroll_it() {
    let mut harness = lock_wait().await;
    harness.backend.recipe.admission = RecipeAdmission::Unqualified;
    let page = harness.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
    let episodes = &page.checkpoints[0].episodes;
    let [episode] = episodes.as_slice() else { panic!("one native lock question, without invented timed symptoms") };
    assert!(matches!(episode.signal, DiagnosticSignal::LockWait { .. }));
    let statements = culprit_mssql_portable::capture::MssqlFocusedRecipeKind::BlockingStatements;
    assert_eq!(
        roster(episode),
        [
            EpisodeQuestion::Preliminary(RecipeSelector::Focused(FocusedRecipeKind::Mssql(statements))),
            EpisodeQuestion::Primary(RecipeSelector::Focused(FocusedRecipeKind::Blocking)),
        ]
    );
    assert!(harness.prepare(&CancellationToken::new()).await.unwrap().is_empty());
    assert_eq!(harness.backend.components.load(Ordering::SeqCst), 0);
    assert_eq!(harness.backend.verified.load(Ordering::SeqCst), 0);
    assert_eq!(harness.backend.calls.opened.load(Ordering::SeqCst), 0);
    assert_eq!(harness.backend.calls.captured.load(Ordering::SeqCst), 0);
    assert!(harness.journal.focused_intents().await.unwrap().is_empty());
}

/// What the holder of a lock runs can be gone in seconds. A request that is only slow runs on.
#[tokio::test]
async fn the_first_question_about_a_lock_wait_goes_before_the_polls_and_no_other_one() {
    let mut waits = lock_wait().await;
    let recipe = &waits.backend.recipe;
    waits.backend.recipe.admission = RecipeAdmission::BuiltinSafety(Box::new(BuiltinRecipeSafety {
        id: "fixture.lock-wait-safety".into(),
        version: 1,
        recipe_id: recipe.id.clone(),
        recipe_version: recipe.version,
        purpose: recipe.purpose,
        selector: recipe.selector.clone(),
        component: waits.backend.component.clone(),
        templates_sha256: digest(b"the statements of the question"),
        budget: recipe.budget.clone(),
    }));
    for (mut harness, before_polls) in [(waits, true), (Harness::new(1).await, false)] {
        let question = harness.prepare(&CancellationToken::new()).await.unwrap().pop().unwrap();
        let live = question.job.live.expect("a request that a poll saw");
        assert_eq!(live.before_polls, before_polls, "{}", question.job.recipe_id);
    }
}

/// One request that waits for a lock in two polls. The server names neither the session that holds it nor the time.
async fn lock_wait() -> Harness {
    let fixture = crate::capture_fixtures::investigations::investigation_fixture();
    let mut record = fixture.baseline_record.record;
    let TelemetryRecord::Activity(row) = &mut record else { panic!("original native Activity point") };
    row.waiting_on_lock = Some(true);
    row.blocking_status = ActivityBlockingStatus::Unknown;
    row.elapsed_ms = Some(culprit_model::Counter::new(40_000));
    let wait = row.wait.as_mut().unwrap();
    wait.class = None;
    wait.identified_resources.clear();
    wait.native_type = Some("native-lock-wait".into());
    wait.elapsed_ms = None;
    wait.owners.clear();
    let mut poll = Frame { source: fixture.baseline_source, records: vec![record] };
    let mut harness = Harness::with_activity(poll.clone()).await;
    let page = harness.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
    assert!(page.checkpoints[0].episodes.is_empty(), "one poll can't show that this wait lasts");
    let SourceObservation::Activity { snapshot: frame, .. } = &mut poll.source.observation else { panic!() };
    frame.at = "2020-01-01T12:01:00Z".into();
    frame.observed_from = frame.at.clone();
    frame.observed_until = frame.at.clone();
    capture_frame(&mut harness.outbox, poll.clone()).await;
    let policies = DiagnosticPolicies::from_inventory(&harness.inventory, "one").unwrap();
    drain_pending(&mut harness.outbox, &policies, &CancellationToken::new(), None).await.unwrap();
    harness.bindings.observe("target", &poll.source, &harness.backend.revision).unwrap();
    harness.backend.recipe.id = "fixture.focused-blocking".into();
    harness.backend.recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Blocking);
    harness
}

#[tokio::test]
async fn unqualified_unknown_activation_changed_routes_and_stricter_caller_caps_never_verify_cost() {
    for withheld in ["unqualified", "activation", "clock", "route", "budget"] {
        let mut harness = Harness::new(1).await;
        match withheld {
            "unqualified" => harness.backend.recipe.admission = RecipeAdmission::Unqualified,
            "activation" => harness.bindings.invalidate("target"),
            "clock" => {
                let mut source = harness.bindings.get("target").unwrap().source.clone();
                let SourceObservation::Activity { snapshot: frame, .. } = &mut source.observation else { panic!() };
                frame.at = "2019-01-01T00:00:00Z".into();
                frame.observed_from = frame.at.clone();
                frame.observed_until = frame.at.clone();
                harness.bindings.observe("target", &source, &harness.backend.revision).unwrap();
            }
            "route" => harness.backend.changed.store(true, Ordering::SeqCst),
            _ => harness.inventory.targets[0].schedules[0].budget.max_queries = 1,
        }
        assert!(harness.prepare(&CancellationToken::new()).await.unwrap().is_empty(), "{withheld}");
        assert_eq!(harness.backend.verified.load(Ordering::SeqCst), 0, "{withheld}");
        assert_eq!(harness.backend.calls.opened.load(Ordering::SeqCst), 0, "{withheld}");
        if withheld == "unqualified" {
            assert_eq!(harness.backend.components.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
async fn existing_outstanding_stage_is_skipped_before_cost_artifact_verification() {
    let mut harness = Harness::new(1).await;
    let candidate = harness.prepare(&CancellationToken::new()).await.unwrap().pop().unwrap();
    let mut scheduler = Scheduler::new(&harness.inventory, "one").unwrap();
    let now = chrono::Utc::now();
    let state = scheduler.initial_state(Duration::ZERO, now).unwrap();
    scheduler.persisted(harness.journal.initialize_scheduler(state).await.unwrap()).unwrap();
    let FocusEnrollment::Enqueued(update) = scheduler.enqueue_focus(candidate.job, Duration::ZERO, now).unwrap() else {
        panic!()
    };
    harness.journal.enqueue_focused(candidate.intent, *update).await.unwrap();
    assert!(harness.prepare(&CancellationToken::new()).await.unwrap().is_empty());
    assert_eq!(harness.backend.verified.load(Ordering::SeqCst), 1, "only the initial preparation verified cost");
}

#[tokio::test]
async fn a_refused_question_is_withheld_and_one_that_fails_rests() {
    let mut harness = Harness::new(1).await;
    harness.backend.accept = false;
    assert!(harness.prepare(&CancellationToken::new()).await.unwrap().is_empty());
    assert!(harness.outbox.records().take_untold().is_empty());
    harness.backend.fail = true;
    assert!(harness.prepare(&CancellationToken::new()).await.unwrap().is_empty());
    let told = harness.outbox.records().take_untold();
    assert!(told.len() == 1 && told[0].stage == Stage::Questions && !told[0].given_up, "{told:?}");
    harness.backend.fail = false;
    harness.backend.accept = true;
    assert!(harness.prepare(&CancellationToken::new()).await.unwrap().is_empty(), "it rests for a minute");
    pass(Duration::from_secs(60)).await;
    assert_eq!(harness.prepare(&CancellationToken::new()).await.unwrap().len(), 1);
}

#[tokio::test]
async fn cancellation_discards_prepared_candidates_without_enrollment_or_native_work() {
    let mut harness = Harness::new(1).await;
    let cancellation = CancellationToken::new();
    harness.backend.cancel = Some(cancellation.clone());
    assert!(harness.prepare(&cancellation).await.unwrap().is_empty());
    assert!(harness.journal.focused_intents().await.unwrap().is_empty());
    assert_eq!(harness.backend.verified.load(Ordering::SeqCst), 1);
    assert!(harness.prepare(&cancellation).await.unwrap().is_empty());
    assert_eq!(harness.backend.verified.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn bounded_scans_resume_after_a_withheld_prefix_instead_of_starving_later_episodes() {
    let mut harness = Harness::new(MAX_QUESTIONS_PER_PASS + 2).await;
    harness.backend.recipe.admission = RecipeAdmission::Unqualified;
    assert!(harness.prepare(&CancellationToken::new()).await.unwrap().is_empty());
    assert_eq!(harness.bindings.planning_position().episode, MAX_QUESTIONS_PER_PASS);
    assert!(harness.prepare(&CancellationToken::new()).await.unwrap().is_empty());
    assert_eq!(harness.bindings.planning_position(), PlanningPosition::default());
    assert_eq!(harness.backend.verified.load(Ordering::SeqCst), 0);
}

/// A reason is written once, so a round that wrote one has done something and doesn't need more time than usual.
#[tokio::test(start_paused = true)]
async fn rounds_that_only_write_reasons_do_not_keep_the_reads_waiting_longer_each_time() {
    let mut harness = Harness::new(MAX_QUESTIONS_PER_PASS).await;
    harness.backend.recipe.admission = RecipeAdmission::Unqualified;
    slow::becomes(Disk { piece: Duration::from_millis(400), write: Duration::ZERO });
    let mut rounds = vec![];
    while rounds.is_empty() || harness.bindings.planning_position() != PlanningPosition::default() {
        let began = tokio::time::Instant::now();
        assert!(harness.prepare(&CancellationToken::new()).await.unwrap().is_empty());
        rounds.push(began.elapsed());
        assert!(rounds.len() < MAX_QUESTIONS_PER_PASS, "{rounds:?}");
    }
    slow::becomes(Disk::default());
    assert!(rounds.len() > 2, "one longer round would have been enough, so this proves nothing: {rounds:?}");
    assert!(rounds.iter().all(|round| *round < Duration::from_secs(4)), "{rounds:?}");
}

#[tokio::test(start_paused = true)]
async fn a_question_that_needs_more_time_gets_it_also_behind_one_that_is_known_to_be_asked() {
    let mut harness = Harness::new(2).await;
    let mut asked = harness.prepare(&CancellationToken::new()).await.unwrap();
    assert_eq!(asked.len(), 2);
    let (other, first) = (asked.pop().unwrap(), asked.pop().unwrap());
    let mut scheduler = Scheduler::new(&harness.inventory, "one").unwrap();
    let now = chrono::Utc::now();
    let state = scheduler.initial_state(Duration::ZERO, now).unwrap();
    scheduler.persisted(harness.journal.initialize_scheduler(state).await.unwrap()).unwrap();
    let FocusEnrollment::Enqueued(update) = scheduler.enqueue_focus(first.job, Duration::ZERO, now).unwrap() else {
        panic!()
    };
    harness.journal.enqueue_focused(first.intent, *update).await.unwrap();
    slow::becomes(Disk { piece: Duration::from_millis(900), write: Duration::ZERO });
    let (mut rounds, mut prepared) = (0, vec![]);
    while prepared.is_empty() && rounds < 6 {
        // The next poll has seen the incidents again, so the search starts over.
        harness.bindings.set_planning_position(PlanningPosition::default());
        prepared = harness.prepare(&CancellationToken::new()).await.unwrap();
        rounds += 1;
    }
    slow::becomes(Disk::default());
    assert_eq!(
        prepared.iter().map(|question| question.intent.key().unwrap()).collect::<Vec<_>>(),
        [other.intent.key().unwrap()]
    );
    assert!(rounds > 1, "one round was enough, so this proves nothing");
}

#[tokio::test(start_paused = true)]
async fn a_question_that_needs_more_time_than_one_round_has_comes_first_until_it_is_known() {
    let mut harness = Harness::new(3).await;
    slow::becomes(Disk { piece: Duration::from_millis(900), write: Duration::ZERO });
    let (mut rounds, mut prepared) = (0, vec![]);
    while prepared.is_empty() && rounds < 6 {
        assert_eq!(harness.bindings.planning_position(), PlanningPosition::default(), "round {rounds}");
        prepared = harness.prepare(&CancellationToken::new()).await.unwrap();
        rounds += 1;
    }
    slow::becomes(Disk::default());
    let page = harness.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 1).await.unwrap();
    assert_eq!(prepared[0].intent.episode_id, page.checkpoints[0].episodes[0].id);
    assert!(rounds > 1, "one round was enough, so this proves nothing");
}

#[tokio::test]
async fn the_real_planner_resolves_a_distinct_followup_ceiling_without_repaying_or_widening_the_baseline() {
    for caller in [None, Some(2), Some(7), Some(64)] {
        let mut harness = Harness::new(1).await;
        harness.inventory.targets[0].schedules[0].budget.max_queries = 6;
        harness.backend.recipe.budget.max_queries = 25;
        let recipe = &harness.backend.recipe;
        harness.backend.recipe.admission = RecipeAdmission::BuiltinSafety(Box::new(BuiltinRecipeSafety {
            id: "fixture.source-safety".into(),
            version: 1,
            recipe_id: recipe.id.clone(),
            recipe_version: recipe.version,
            purpose: recipe.purpose,
            selector: recipe.selector.clone(),
            component: harness.backend.component.clone(),
            templates_sha256: digest(b"exact-controlled-reader"),
            budget: recipe.budget.clone(),
        }));
        harness.backend.followup_budget =
            caller.map(|max_queries| CollectionBudget { max_queries, ..CollectionBudget::default() });
        let candidate = harness.prepare(&CancellationToken::new()).await.unwrap().pop().unwrap();
        assert_eq!(candidate.intent.qualification.budget().max_queries, caller.unwrap_or(6).min(25));
        assert_eq!(harness.inventory.targets[0].schedules[0].budget.max_queries, 6);
        assert!(candidate.intent.qualification.cost_evidence().is_none());
        assert_eq!(harness.backend.verified.load(Ordering::SeqCst), 0, "no measured artifact is invented or resolved");
        assert_eq!(harness.backend.builtin_verified.load(Ordering::SeqCst), 1);
        assert_eq!(harness.backend.calls.captured.load(Ordering::SeqCst), 0);
        let budget = harness
            .bindings
            .get("target")
            .unwrap()
            .budget(&harness.backend, &harness.inventory.targets[0])
            .unwrap()
            .unwrap();
        assert_eq!(budget.max_queries, caller.unwrap_or(6));
        harness.backend.accept = false;
        assert!(
            harness.prepare(&CancellationToken::new()).await.unwrap().is_empty(),
            "caller budget is never safety authority"
        );
    }
}

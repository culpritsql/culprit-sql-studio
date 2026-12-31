//! A question that nobody asks says why in its incident, and costs the server nothing.

use super::super::Investigations;
use super::{
    runtime::Runtime,
    source_reads::recovery::restart,
    support::{Frame, Harness, WITHOUT_RECIPES, too_busy},
};
use crate::{
    capture_fixtures::investigations::investigation_fixture,
    collector::{diagnostics::drain_pending, outbox::pass},
};
use culprit_collector::failing::Stage;
use culprit_core::telemetry::*;
use culprit_model::error::PressureReading;
use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
use culprit_protocol::{
    CollectionBudget, DiagnosisRefusal, DiagnosticAnalysisStatus, RestingPool, SourcePartition,
    collector_fleet::DiagnosticAnalysisIssue,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn a_question_that_can_not_be_asked_tells_its_incident_why() {
    use DiagnosticAnalysisIssue::{CostUnqualified, Queued, Unsupported};
    type Cause = fn(&mut Harness);
    let causes: [(&str, Cause, DiagnosticAnalysisIssue); 6] = [
        ("unmeasured", |fixture| fixture.backend.recipe.admission = RecipeAdmission::Unqualified, CostUnqualified),
        ("refused by the verifier", |fixture| fixture.backend.accept = false, CostUnqualified),
        ("measured in another build", |fixture| fixture.backend.component.revision = None, CostUnqualified),
        (
            "measured for higher limits",
            |fixture| {
                fixture.backend.followup_budget = Some(CollectionBudget { max_queries: 1, ..Default::default() });
            },
            CostUnqualified,
        ),
        (
            "unknown to the engine",
            |fixture| {
                fixture.backend.recipe.admission = RecipeAdmission::Unqualified;
                fixture.backend.recipe.selector =
                    RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitWriters));
            },
            Unsupported,
        ),
        // The next poll finds out where the connection leads now.
        ("connection changed", |fixture| fixture.backend.changed.store(true, Ordering::SeqCst), Queued),
    ];
    for (cause, set, expected) in causes {
        let mut runtime = Runtime::new().await;
        assert_eq!(runtime.only_issue().await, Some(Queued));
        set(&mut runtime.fixture);
        let before = runtime.native_calls();
        assert!(!runtime.enroll().await, "{cause}");
        assert_eq!(runtime.only_issue().await, Some(expected), "{cause}");
        assert_eq!(runtime.native_calls(), before, "{cause}");
    }
}

/// The engine declares that the poll itself tells who is responsible. The incident then doesn't blame the server for a
/// question that nobody has.
#[tokio::test]
async fn an_incident_that_is_the_whole_story_has_no_open_question() {
    let mut runtime = Runtime::new().await;
    let rows = runtime.fixture.backend.activity.records.clone();
    runtime.fixture.backend.is_whole_story = true;
    for poll in 0..2 {
        let before = runtime.native_calls();
        assert!(!runtime.enroll().await, "poll {poll}");
        assert_eq!(runtime.native_calls(), before, "poll {poll}");
        let incident = runtime.only_incident().await.into_history();
        assert_eq!((incident.analysis, incident.issue), (DiagnosticAnalysisStatus::Recorded, None), "poll {poll}");
        runtime.next_baseline(rows.clone()).await;
    }
}

/// Nobody planned for this failure, so only the shared rule says what becomes of the question.
#[tokio::test]
async fn a_question_that_always_fails_costs_only_itself_over_two_restarts() {
    use DiagnosticAnalysisIssue::{GivenUp, Queued};
    let mut runtime = Runtime::new().await;
    let rows = runtime.fixture.backend.activity.records.clone();
    runtime.fixture.backend.fail = true;
    let mut tries = 0;
    for minute in 0..30 {
        if minute > 0 {
            pass(Duration::from_secs(60)).await;
        }
        if minute == 2 || minute == 10 {
            let backend = &runtime.fixture.backend;
            let (source, revision) = (backend.activity.source.clone(), backend.revision.clone());
            runtime = restart(runtime, 0).await;
            runtime.investigations.bindings.observe("target", &source, &revision).unwrap();
        }
        // The polls go on, and the incident with them.
        runtime.next_baseline(rows.clone()).await;
        let before = runtime.fixture.backend.verified.load(Ordering::SeqCst);
        assert!(!runtime.enroll().await);
        let tried = runtime.fixture.backend.verified.load(Ordering::SeqCst) > before;
        // After 1, 2, 4, 8 and 8 minutes.
        assert_eq!(tried, [0, 1, 3, 7, 15, 23].contains(&minute), "minute {minute}");
        tries += u32::from(tried);
        let issue = runtime.only_issue().await.unwrap();
        if tries < 6 {
            assert_eq!(issue, Queued, "minute {minute}");
        } else {
            assert!(matches!(&issue, GivenUp { tries: 6, .. }), "minute {minute}: {issue:?}");
        }
    }
    let failing = runtime.fixture.outbox.records().failing();
    assert_eq!((tries, failing.given_up_in_all(Stage::Questions)), (6, 1));
    runtime.fixture.backend.fail = false;
    assert!(!runtime.enroll().await, "nobody asks it again by itself");
}

/// The catalog is invalid from the start of the run, or the queue refuses the question itself. Then a neighbour on the
/// same connection gets its answer all the while.
#[tokio::test]
async fn a_question_that_breaks_a_rule_at_every_try_says_so_in_the_end() {
    use DiagnosticAnalysisIssue::{GivenUp, NativeContextGone, Queued};
    for (rule, has_neighbour) in [("investigation.catalog", false), ("diagnostic.pin.planted", true)] {
        let mut runtime = Runtime::from_fixture(Harness::new(1 + usize::from(has_neighbour)).await).await;
        let rows = runtime.fixture.backend.activity.records.clone();
        let incidents = runtime.issues().await.into_iter().map(|(incident, _)| incident).collect::<Vec<_>>();
        let (refused, neighbour) = (&incidents[0], incidents.get(1));
        if let Some(neighbour) = neighbour {
            runtime.queue_only_questions_of(neighbour).await;
        } else {
            runtime.fixture.backend.loses_catalog = Some(AtomicBool::new(true));
        }
        let (mut tries, mut answers) = (0, 0);
        for minute in 0..30 {
            if minute > 0 {
                pass(Duration::from_secs(60)).await;
            }
            runtime.next_baseline(rows.clone()).await;
            let is_answered = runtime.enroll().await;
            if is_answered {
                runtime.answer().await;
                answers += 1;
            }
            // After 1, 2, 4, 8 and 8 minutes.
            tries += u64::from([0, 1, 3, 7, 15, 23].contains(&minute));
            let refusal = DiagnosisRefusal::Incident { incident: refused.clone(), rule: Some(rule.to_owned()) };
            let counted = [(("saved-source".to_owned(), refusal), tries)].into();
            assert_eq!(runtime.fixture.outbox.delivery().newest_refusals(), counted, "{rule}, minute {minute}");

            let issues = runtime.issues().await.into_iter().collect::<BTreeMap<_, _>>();
            let expected = if tries < 6 { Queued } else { GivenUp { rule: rule.to_owned(), tries: 6 } };
            assert_eq!(issues[refused], Some(expected), "{rule}, minute {minute}");
            // It never waits for a question that nobody asks.
            if let Some(neighbour) = neighbour {
                assert_eq!(issues[neighbour], Some(NativeContextGone), "minute {minute}");
            }
        }
        // The first question, and one more each time that twice as many polls have seen the page.
        assert_eq!((tries, answers), (6, if has_neighbour { 5 } else { 0 }));
        let failing = runtime.fixture.outbox.records().failing();
        assert_eq!(failing.given_up_in_all(Stage::Questions), 1);
        let now = culprit_collector::clock::now().timestamp_millis();
        assert_eq!(failing.broken(Stage::Questions, now), None, "nothing is wrong with the other questions");
    }
}

/// The incident couldn't take the reason when the last try failed. The next search writes it, and only once.
#[tokio::test]
async fn a_question_that_was_given_up_says_so_although_its_first_note_was_lost() {
    use DiagnosticAnalysisIssue::{GivenUp, Queued};
    let mut runtime = Runtime::new().await;
    let (incident, _) = runtime.issues().await.pop().unwrap();
    runtime.fixture.backend.fail = true;
    for refused in [Some(incident), None] {
        runtime.refuse_changes(refused.clone().into_iter().collect()).await;
        let before = runtime.written().await;
        for minutes in [0, 1, 2, 4, 8, 8] {
            pass(Duration::from_secs(60 * minutes)).await;
            assert!(!runtime.enroll().await);
        }
        assert_eq!(runtime.fixture.outbox.records().failing().given_up_in_all(Stage::Questions), 1);
        let issue = runtime.only_issue().await;
        if refused.is_some() {
            assert_eq!(issue, Some(Queued));
        } else {
            assert!(matches!(issue, Some(GivenUp { tries: 6, .. })), "{issue:?}");
        }
        assert_eq!(runtime.written().await, before + u64::from(refused.is_none()));
    }
}

/// A poll that sees the same wait again knows nothing new about its question.
#[tokio::test]
async fn the_reason_stays_until_the_question_can_be_asked() {
    use DiagnosticAnalysisIssue::{CostUnqualified, Queued};
    let mut runtime = Runtime::new().await;
    let rows = runtime.fixture.backend.activity.records.clone();
    runtime.fixture.backend.accept = false;
    assert!(!runtime.enroll().await);
    for _ in 0..2 {
        runtime.next_baseline(rows.clone()).await;
        assert_eq!(runtime.only_issue().await, Some(CostUnqualified));
        assert!(!runtime.enroll().await);
    }
    runtime.fixture.backend.accept = true;
    assert!(runtime.enroll().await);
    assert_eq!(runtime.only_issue().await, Some(Queued));
}

/// The polls find that there is no gap for the question, and the search finds that nobody may ask it. Each of the two is
/// right, but the incident says only the one that lasts.
#[tokio::test]
async fn an_incident_is_written_once_for_a_poll_whatever_the_search_for_its_question_finds() {
    use DiagnosticAnalysisIssue::{CostUnqualified, NoGapBetweenPolls};
    let mut runtime = Runtime::new().await;
    let rows = runtime.fixture.backend.activity.records.clone();
    runtime.crowded = true;
    runtime.next_baseline(rows.clone()).await;
    assert_eq!(runtime.only_issue().await, Some(NoGapBetweenPolls));
    runtime.fixture.backend.accept = false;
    let before = runtime.written().await;
    assert!(!runtime.enroll().await);
    for poll in 1..=20 {
        runtime.next_baseline(rows.clone()).await;
        for _ in 0..3 {
            assert!(!runtime.enroll().await);
        }
        assert_eq!(runtime.only_issue().await, Some(CostUnqualified));
        assert_eq!(runtime.written().await, before + 1 + poll, "poll {poll}");
    }
}

/// Nothing is read from this pool, so no poll can say it.
#[tokio::test]
async fn an_incident_says_once_that_its_question_waits_for_a_pool_that_rests() {
    let mut runtime = Runtime::new().await;
    let rows = runtime.fixture.backend.activity.records.clone();
    assert!(runtime.enroll().await);
    let (since, databases) = ("2026-01-05T10:00:00Z".to_owned(), ["orders", "billing"].map(str::to_owned));
    let own = runtime.fixture.inventory.targets[0].admission_group.clone();
    let rest = |pool: &str| RestingPool { pool: pool.into(), since: since.clone(), databases: databases.clone() };
    let before = runtime.written().await;
    for (pool, says, written) in [
        ("another".to_owned(), DiagnosticAnalysisIssue::Queued, before),
        (own, DiagnosticAnalysisIssue::PoolRests { since: since.clone(), databases: databases.clone() }, before + 1),
    ] {
        assert!(runtime.investigations.wait_for_pools(&[rest(&pool)], 1));
        for _ in 0..3 {
            runtime.reconcile().await;
            assert!(!runtime.investigations.has_more_to_tell());
            assert_eq!((runtime.only_issue().await, runtime.written().await), (Some(says.clone()), written));
        }
    }
    // The question is still in the queue, and the next poll finds it there.
    assert!(!runtime.investigations.wait_for_pools(&[], 1));
    assert_eq!(runtime.fixture.journal.focused_intents().await.unwrap().len(), 1);
    runtime.next_baseline(rows).await;
    assert_eq!(runtime.only_issue().await, Some(DiagnosticAnalysisIssue::Queued));
}

/// Such a question asks for no load itself, so it has no try of its own that could say it. Whoever looks every minute
/// finds another number each time, and that is no news.
#[tokio::test]
async fn an_incident_says_once_that_its_question_waits_until_somebody_finds_room() {
    use DiagnosticAnalysisIssue::{PutOff, Queued};
    let unknown = PressureReading { value: None, resource: None, ..too_busy() };
    for load in [too_busy(), unknown] {
        let mut runtime = Runtime::new().await;
        assert!(runtime.enroll().await);
        runtime.reconcile().await;
        assert_eq!(runtime.only_issue().await, Some(Queued));
        let before = runtime.written().await;
        for minute in 0..3 {
            let value = load.value.map(|value| value + f64::from(minute));
            runtime.refuse_a_read(PressureReading { value, ..load.clone() }).await;
            for _ in 0..2 {
                runtime.reconcile().await;
                assert_eq!(runtime.only_issue().await, Some(PutOff { load: load.clone() }));
                assert_eq!(runtime.written().await, before + 1);
            }
        }
        assert_eq!(runtime.fixture.journal.focused_intents().await.unwrap().len(), 1, "the question is still there");
    }
}

/// The queue refuses a read about an original that another connection recorded, or that came back from the archive after
/// a lost disk. So nobody tries, and the incident says why once.
#[tokio::test]
async fn a_question_whose_connection_nothing_proves_is_never_sent_and_says_so_once() {
    use DiagnosticAnalysisIssue::{ConnectionUnproven, Queued};
    let mut runtime = Runtime::new().await;
    runtime.fixture.backend.saved_connection = Some("another");
    let (before, calls) = (runtime.written().await, runtime.native_calls());
    for _ in 0..5 {
        assert!(!runtime.enroll().await);
        assert_eq!(runtime.only_issue().await, Some(ConnectionUnproven));
        assert_eq!(runtime.written().await, before + 1);
    }
    assert_eq!(runtime.native_calls(), calls);
    assert!(runtime.fixture.journal.focused_intents().await.unwrap().is_empty());

    runtime.fixture.backend.saved_connection = Some("saved-source");
    assert!(runtime.enroll().await);
    assert_eq!(runtime.only_issue().await, Some(Queued));
}

/// Each poll of the one connection is followed by one of the other. Both see the same incident, and neither may ask about
/// it, each for a reason of its own.
#[tokio::test]
async fn two_connections_to_one_database_do_not_write_over_the_reason_of_each_other() {
    use DiagnosticAnalysisIssue::{CostUnqualified, Queued, Unsupported};
    for first in [0, 1] {
        let mut runtime = Runtime::new().await;
        let rows = runtime.fixture.backend.activity.records.clone();
        let inventory = &mut runtime.fixture.inventory;
        let other =
            FleetTarget { id: "other".into(), connection: WITHOUT_RECIPES.into(), ..inventory.targets[0].clone() };
        inventory.targets.push(other);
        let bindings = std::mem::take(&mut runtime.investigations.bindings);
        runtime.investigations = Investigations::new(&runtime.fixture.inventory, "one");
        runtime.investigations.bindings = bindings;
        runtime.fixture.backend.accept = false;
        assert_eq!(runtime.only_issue().await, Some(Queued));

        let before = runtime.written().await;
        for poll in 1..=20 {
            runtime.next_baseline(rows.clone()).await;
            let binding = runtime.investigations.bindings.get("target").unwrap();
            let (source, revision) = (binding.source.clone(), binding.revision.clone());
            runtime.investigations.bindings.observe("other", &source, &revision).unwrap();
            for target in [first, 1 - first] {
                runtime.follow_read_of(target).await;
            }
            assert!(!runtime.enroll().await);
            assert_eq!(runtime.only_issue().await, Some([CostUnqualified, Unsupported][first].clone()));
            assert_eq!(runtime.written().await, before + poll + 1, "poll {poll}");
        }
        // The other one keeps silent, also while the connection that gave the reason is away.
        runtime.investigations.bindings.invalidate(["target", "other"][first]);
        assert!(!runtime.enroll().await);
        assert_eq!(runtime.written().await, before + 21);
        // As soon as one of them may ask, its question ends the reason of the other.
        runtime.fixture.backend.accept = true;
        runtime.next_baseline(rows).await;
        assert!(runtime.enroll().await);
        assert_eq!(runtime.only_issue().await, Some(Queued));
    }
}

pub(super) fn server(name: &str, start: Option<String>) -> SourcePartition {
    SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: culprit_model::EngineId::from_static("mssql"),
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("fixture-replica-set"),
            native: NativeIdentity::new(name),
        }),
        epoch: start,
    }
}

/// The request ended with its server run, or its connection leads to another server now.
#[tokio::test]
async fn a_question_for_a_server_that_does_not_answer_any_more_says_so_and_asks_no_other() {
    use DiagnosticAnalysisIssue::{Queued, SourceChanged};
    for (restarted, known_elsewhere, expected) in
        [(true, false, SourceChanged), (false, false, SourceChanged), (false, true, Queued)]
    {
        let fixture = investigation_fixture();
        let mut source = fixture.baseline_source;
        let start = source.observation.activity().unwrap().epoch.clone();
        source.partition = server("first", start.clone());
        let activity = Frame { source, records: vec![fixture.baseline_record.record] };
        let mut runtime = Runtime::from_fixture(Harness::with_activity(activity).await).await;
        assert_eq!(runtime.only_issue().await, Some(Queued));
        let binding = runtime.investigations.bindings.get("target").unwrap();
        let (first, revision) = (binding.source.clone(), binding.revision.clone());
        let source = &mut runtime.fixture.backend.activity.source;
        if restarted {
            let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!() };
            snapshot.epoch = Some("another-start".into());
            source.partition = server("first", snapshot.epoch.clone());
        } else {
            source.partition = server("second", start);
        }
        runtime.next_baseline(vec![]).await;
        if known_elsewhere {
            runtime.investigations.bindings.observe("replica", &first, &revision).unwrap();
        }
        let before = runtime.native_calls();
        runtime.follow_read().await;
        assert_eq!(runtime.native_calls(), before);
        assert!(runtime.fixture.journal.focused_intents().await.unwrap().is_empty());
        assert_eq!(runtime.only_issue().await, Some(expected), "{restarted} {known_elsewhere}");
    }
}

impl Runtime {
    /// From now on, every change of these incidents breaks a rule.
    async fn refuse_changes(&mut self, incidents: BTreeSet<String>) {
        self.fixture.plant(move |change| incidents.contains(&change.episode.id)).await;
    }

    async fn queue_only_questions_of(&mut self, incident: &str) {
        let plant = || {
            let incidents = Some([incident.to_owned()].into());
            move |files: &mut crate::collector::outbox::Files| {
                files.questions_only_of = incidents;
                Ok(())
            }
        };
        self.fixture.outbox.files.run(plant).await.unwrap();
    }

    /// Everything that comes of the queued question.
    pub(super) async fn answer(&mut self) {
        let job = self.take_focus().await;
        let result = self.execute(&job).await;
        self.finish(result.outcome).await;
        let policies = self.policies();
        drain_pending(&mut self.fixture.outbox, &policies, &CancellationToken::new(), None).await.unwrap();
        self.reconcile().await;
    }

    async fn captures(&self) -> usize {
        self.fixture.outbox.status(50, None).await.unwrap().entries.len()
    }
}

/// The reason is only a note. The incidents before and after this one get theirs, and the polls go on.
#[tokio::test]
async fn a_reason_that_breaks_a_rule_costs_only_itself() {
    use DiagnosticAnalysisIssue::{CostUnqualified, Queued};
    let mut runtime = Runtime::from_fixture(Harness::new(3).await).await;
    let rows = runtime.fixture.backend.activity.records.clone();
    runtime.fixture.backend.recipe.admission = RecipeAdmission::Unqualified;
    let [_, (refused, _), _] = &runtime.issues().await[..] else { panic!("three incidents") };
    let refused = refused.clone();
    runtime.refuse_changes([refused.clone()].into()).await;
    let says = |issues: Vec<(String, Option<DiagnosticAnalysisIssue>)>| issues.into_iter().map(|(_, issue)| issue);

    assert!(!runtime.enroll().await);
    let others_only = [Some(CostUnqualified), Some(Queued), Some(CostUnqualified)];
    assert!(says(runtime.issues().await).eq(others_only));
    let captures = runtime.captures().await;
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.captures().await, captures, "nothing of a refused reason stays");
    let rule = Some("diagnostic.commit.planted".to_owned());
    let refusal = DiagnosisRefusal::Incident { incident: refused, rule };
    let counted = [(("saved-source".to_owned(), refusal), 2)].into();
    assert_eq!(runtime.fixture.outbox.delivery().newest_refusals(), counted);

    runtime.refuse_changes(BTreeSet::new()).await;
    assert!(!runtime.enroll().await);
    let all = [Some(CostUnqualified), Some(CostUnqualified), Some(CostUnqualified)];
    assert!(says(runtime.issues().await).eq(all.clone()), "the next round tries again");
    runtime.next_baseline(rows).await;
    assert!(says(runtime.issues().await).eq(all));
}

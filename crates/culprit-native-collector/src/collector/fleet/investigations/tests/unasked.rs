//! A question that nobody asks says why in its incident, and costs the server nothing.

use super::super::Investigations;
use super::{
    runtime::Runtime,
    support::{Frame, Harness, WITHOUT_RECIPES},
};
use crate::{capture_fixtures::investigations::investigation_fixture, collector::diagnostics::Planted};
use culprit_core::telemetry::*;
use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
use culprit_protocol::{CollectionBudget, DiagnosisRefusal, SourcePartition, collector_fleet::DiagnosticAnalysisIssue};
use std::{collections::BTreeSet, sync::atomic::Ordering};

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

fn server(name: &str, start: Option<String>) -> SourcePartition {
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
        self.fixture.plant(move |change| incidents.contains(&change.episode.id).then_some(Planted::BrokenRule)).await;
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

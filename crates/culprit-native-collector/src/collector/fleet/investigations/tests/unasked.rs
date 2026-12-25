//! A question that nobody asks says why in its incident, and costs the server nothing.

use super::{
    runtime::Runtime,
    support::{Frame, Harness},
};
use crate::capture_fixtures::investigations::investigation_fixture;
use culprit_core::telemetry::*;
use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
use culprit_protocol::{CollectionBudget, SourcePartition, collector_fleet::DiagnosticAnalysisIssue};
use std::sync::atomic::Ordering;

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

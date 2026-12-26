use super::*;
use crate::capture_fixtures::page_task_holders::PageTaskHolderCase;
use crate::capture_fixtures::page_task_holders::page_task_holder_fixture;
use culprit_mssql::request_work::mssql_request_statement_identity;
use culprit_protocol::collector_fleet::MissingIdentity;
use culprit_protocol::{ActivityCondition, DiagnosticLifecycle, collector_fleet::DiagnosticAnalysisIssue};

fn population_recipe() -> RecipeDescriptor {
    RecipeDescriptor {
        id: "fixture.paired-task-population".into(),
        selector: RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWaitTasks,
        )),
        ..recipe()
    }
}

fn frame(second: u32, token: bool) -> Frame {
    let fixture = page_task_holder_fixture(PageTaskHolderCase::QualifiedBoth);
    let mut source = fixture.activity_source;
    let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut source.observation else {
        panic!()
    };
    native.at = clock(second);
    native.observed_from = clock(second);
    native.observed_until = clock(second + 1);
    let mut records = fixture.activity_rows;
    for (index, row) in records.iter_mut().enumerate() {
        let TelemetryRecord::Activity(row) = row else { panic!() };
        row.elapsed_ms = Some(culprit_model::Counter::new(if index == 0 { 420_000 } else { 1 }));
        if index == 0 {
            row.key.session.generation = "2020-01-01T11:58:00.0000000".into();
            row.key.request.as_mut().unwrap().generation = "2020-01-01T11:58:01.0000000".into();
            row.statement_identity = Some(
                mssql_request_statement_identity(&"AB".repeat(64), 0, -1, 5).expect("valid synthetic native statement"),
            );
            assert!(CurrentRequestWorkProfile::MssqlRequest.matches_identity(
                &row.key,
                row.scope,
                row.statement_identity.as_ref().unwrap()
            ));
            if !token {
                row.statement_identity = None;
            }
        }
    }
    Frame { source, records }
}

/// The incident says how far its general question is. Whether the tasks can be asked too changes nothing about that,
/// and a statement that only a later poll shows doesn't repair the first one.
#[tokio::test]
async fn the_state_of_a_long_running_request_follows_its_general_question_and_never_its_tasks() {
    let general = RecipeDescriptor {
        id: "fixture.current-request-work".into(),
        selector: RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
        ..recipe()
    };
    let unqualified = DiagnosticAnalysisIssue::CostUnqualified;
    let nameless = DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Statement };
    for (recipes, first_token, issue) in [
        (vec![general.clone()], true, unqualified.clone()),
        (vec![general.clone(), population_recipe()], true, unqualified),
        (vec![population_recipe()], true, DiagnosticAnalysisIssue::Unsupported),
        (vec![general, population_recipe()], false, nameless),
    ] {
        let mut harness = Harness::new().await;
        harness.policies = policies(recipes);
        harness.capture(frame(0, first_token)).await;
        let original = harness.capture(frame(5, first_token)).await;
        assert_eq!(harness.work(2).await, 2, "the second poll opens the case");
        let first = harness
            .checkpoint()
            .await
            .episodes
            .into_iter()
            .find(|episode| {
                matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
            })
            .unwrap();
        assert_eq!(first.first.capture, original);
        assert_eq!(first.issue, Some(issue));
        harness.capture(frame(10, true)).await;
        assert_eq!(harness.work(1).await, 1);
        let updated = harness.checkpoint().await.episodes.into_iter().find(|episode| episode.id == first.id).unwrap();
        assert_eq!(updated.first, first.first);
        assert_ne!(updated.latest, first.latest);
        assert_eq!(updated.analysis, first.analysis);
        assert_eq!(updated.issue, first.issue);
        assert_eq!(updated.lifecycle, DiagnosticLifecycle::Active);
        assert!(updated.recovery.is_none());
        assert_eq!(harness.calls.counts(), [3; 4]);
    }
}

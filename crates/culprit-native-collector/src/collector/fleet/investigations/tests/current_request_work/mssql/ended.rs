//! A long request that is over before Culprit looks closer. The poll had kept the handle of its plan, and the server can
//! still have the plan.
use super::*;
use crate::collector::fleet::investigations::tests::source_reads::statement_plans;
use culprit_core::telemetry::SessionNativeContext;
use culprit_mssql::{
    source_read::{named_statement::NamedStatement, prerequisite::MssqlPrerequisite},
    test_support::long_request::session,
};
use culprit_mssql_portable::capture::MssqlQuestion;

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions);

/// The closer look found another request in its place. `plan` is the handle that the poll had recorded.
pub(in crate::collector::fleet::investigations::tests) async fn gone(plan: Option<&str>) -> Runtime {
    let mut poll = original_activity();
    let TelemetryRecord::Activity(row) = &mut poll.records[0] else { panic!("a poll saw the request") };
    row.session_context = Some(Box::new(session(&row.key, plan, SessionNativeContext::Mssql)));
    assert!(row.is_valid());
    let mut fixture = fixture_for(poll).await;
    let context = fixture.backend.activity.source.activity_read_context().unwrap();
    let plans = statement_plans::recipe(&fixture, &context);
    fixture.backend.additional_recipes.push(plans);
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert!(runtime.enroll().await);
    let intent = selected_intent(&runtime).await;
    let looked = current_frame(intent.focus.activity_participant().unwrap(), MssqlWorkCase::Changed);
    runtime.fixture.backend.current_work = Some(looked);
    runtime.answer().await;
    runtime
}

#[tokio::test]
async fn the_plan_of_a_request_that_is_over_is_asked_for_once() {
    let mut runtime = gone(Some("CCDD")).await;
    let opened = runtime.only_incident().await;
    assert_eq!(opened.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
    let rows = runtime.fixture.backend.activity.records.clone();

    assert!(runtime.enroll().await);
    let intent = selected_intent(&runtime).await;
    let DiagnosticFocus::SourceRead { focus } = &intent.focus else { panic!("{:?}", intent.focus) };
    let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedEndedRequest { request, statement }) =
        &focus.prerequisite
    else {
        panic!("{:?}", focus.prerequisite)
    };
    assert_eq!((focus.question, focus.basis.as_ref()), (QUESTION, &opened.first));
    assert_eq!(NamedStatement::of_request(request).as_ref(), Some(statement.as_ref()));

    runtime.answer().await;
    let answered = runtime.only_incident().await;
    let stage = answered.source_reads.get(QUESTION).unwrap();
    assert!(matches!(stage.state, SourceReadStageState::Answered { .. }), "{stage:?}");
    assert!(answered.report.is_none(), "nobody saw the request at work");

    // The polls can go on showing it, for example because the closer look came between two runs of the same loop.
    for poll in 1..=3 {
        runtime.next_baseline(rows.clone()).await;
        assert!(!runtime.enroll().await, "poll {poll} asks for the same plan again");
    }
}

/// It hadn't run for long, or the server had no plan for it.
#[tokio::test]
async fn nothing_more_is_asked_about_a_request_that_is_over_without_the_handle_of_its_plan() {
    let mut runtime = gone(None).await;
    assert_eq!(runtime.only_incident().await.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
    let calls = runtime.native_calls();
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), calls);
}

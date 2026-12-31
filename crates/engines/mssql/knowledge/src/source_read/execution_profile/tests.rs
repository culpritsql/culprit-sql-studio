use super::*;
use crate::test_support::page_waits::{identified_request, writer};
use culprit_model::coverage::SourceState;

fn answer(observed_at: &str, profiles: ExecutionProfileAvailability) -> CurrentExecutionProfileAnswer {
    let (request, context) = (identified_request(), writer().1);
    CurrentExecutionProfileAnswer {
        basis: request.parent.clone(),
        basis_context: context.clone(),
        current_work: request.parent.clone(),
        prerequisite_observed_until: observed_at.into(),
        result: request.parent.capture_ref(),
        result_context: context,
        observation: request.parent.clone(),
        observed_at: observed_at.into(),
        checked_until: observed_at.into(),
        binding: FocusedRequestBinding::Matched,
        membership: FocusedRequestMembership::Observed,
        source_state: SourceState::Collected,
        evidence: CurrentExecutionProfileEvidence {
            profile_rows: 0,
            profile_nodes: 0,
            profiles_limited: false,
            nodes_limited: false,
            tasks_limited: false,
            workers_hidden: false,
            no_finished_run: false,
            runs_missing: None,
            nodes: vec![],
            relational_inputs: None,
        },
        profiles,
    }
}

/// The asked request had ended, or the server didn't show its operators. The same statement may still run elsewhere.
#[test]
fn only_an_answer_that_shows_operators_saw_the_statement_at_work() {
    let read_at = "2026-11-13T09:59:30Z";
    assert_eq!(answer(read_at, ExecutionProfileAvailability::Observed).saw_work_at(), Some(read_at));
    assert_eq!(answer(read_at, ExecutionProfileAvailability::NotObserved).saw_work_at(), None);
}

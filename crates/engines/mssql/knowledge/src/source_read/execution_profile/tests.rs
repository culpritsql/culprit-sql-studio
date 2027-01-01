use super::*;
use crate::test_support::page_waits::{identified_request, writer};
use culprit_model::coverage::SourceState;
use culprit_protocol::SourcePartition;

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

/// After a failover or a restart the numbers of the same session can stand for somebody else's work.
#[test]
fn the_operators_of_a_request_are_read_only_where_a_poll_saw_it() {
    let (request, context) = (identified_request(), writer().1);
    let proof = CurrentExecutionPrerequisite {
        observation: Box::new(request.parent.clone()),
        request: Box::new(request),
        observed_until: context.observed_until.clone(),
        exchange_wait: None,
    };
    let read_in = |change: fn(&mut NativeReadContext)| {
        let mut context = context.clone();
        change(&mut context);
        let policy = super::super::definition(MssqlQuestion::CurrentExecutionProfile).policy;
        proof.native_focus(&SourceReadExecutionScope::under(policy, &context).unwrap()).is_ok()
    };
    assert!(read_in(|_| ()));
    assert!(!read_in(|context| context.database_writable = Some(false)));
    let after_a_restart = read_in(|context| {
        let SourcePartition::InstanceLocal { epoch, .. } = &mut context.partition else { unreachable!() };
        *epoch = Some("another-epoch".into());
    });
    assert!(!after_a_restart);
}

use super::super::{
    ExecutionProfileNodeEvidence, ExecutionProfileThreadEvidence, ExecutionThreadRange,
    MssqlExecutionOperatorsUnavailable, MssqlExecutionProfilesUnavailable, ParallelOperatorContextGap,
};
use super::*;
use crate::rights;
use culprit_model::error::SourceRefusal;

fn no_observations() -> CurrentExecutionProfileEvidence {
    CurrentExecutionProfileEvidence {
        profile_rows: 0,
        profile_nodes: 0,
        profiles_limited: false,
        tasks_limited: false,
        workers_hidden: false,
        no_finished_run: false,
        runs_missing: None,
        nodes_limited: false,
        nodes: vec![],
        relational_inputs: None,
    }
}

#[test]
fn history_reuses_only_recorded_limitations_and_preserves_distinct_empty_and_unavailable_states() {
    let evidence = no_observations();
    assert!(evidence.is_valid());
    let unavailable = MssqlExecutionProfiles::Unavailable { reason: MssqlExecutionProfilesUnavailable::MetadataHidden };
    let empty = MssqlExecutionProfiles::Observed {
        observed_from: "2026-03-04T06:00:00Z".into(),
        observed_until: "2026-03-04T06:00:01Z".into(),
        rows: vec![],
        limited: false,
        operators: MssqlExecutionOperators::Unavailable { reason: MssqlExecutionOperatorsUnavailable::PlanUnavailable },
    };
    for (profiles, summary, gap, plan_unavailable) in [
        (
            unavailable,
            message!("view.execution_profile.unavailable"),
            ParallelOperatorContextGap::ProfilesUnavailable,
            false,
        ),
        (empty, message!("view.execution_profile.not_observed"), ParallelOperatorContextGap::PlanUnavailable, true),
    ] {
        let history: Vec<_> = evidence.incident_history_words(profiles.availability(), SourceState::Partial).collect();
        let explanation = evidence.describe(
            &profiles,
            SourceState::Partial,
            ParallelOperatorContext { examined_profile_rows: 0, observations: vec![], gaps: vec![gap] },
        );
        assert_eq!(history[0], summary);
        assert_eq!(explanation.summary, summary);
        assert_eq!(history[1..], explanation.limitations[..history.len() - 1]);
        assert_eq!(history.last(), Some(&message!("view.execution_profile.partial")));
        assert!(!history[1..].contains(&summary));
        assert!(explanation.limitations.contains(&summary));
        assert_eq!(
            explanation.limitations.contains(&message!("view.execution_profile.plan_unavailable")),
            plan_unavailable
        );
        assert_eq!(explanation.mechanisms, [message!("view.execution_profile.no_pattern")]);
    }
}

#[test]
fn uneven_output_requires_every_thread_counter_and_preserves_bigint_precision() {
    let counter = ExecutionThreadRange {
        observed: 2,
        interpreted: 2,
        negative: 0,
        minimum: Some(culprit_model::Counter::new(0)),
        maximum: Some(culprit_model::Counter::new(9_007_199_254_740_993)),
    };
    let mut evidence = CurrentExecutionProfileEvidence {
        profile_rows: 2,
        profile_nodes: 1,
        nodes: vec![ExecutionProfileNodeEvidence {
            node_id: 17,
            rows_returned: counter.clone(),
            estimated_rows: counter.clone(),
            rows_read: counter.clone(),
            elapsed_ms: counter.clone(),
            physical_reads: counter.clone(),
            spill_write_pages: ExecutionThreadRange { maximum: Some(culprit_model::Counter::new(0)), ..counter },
            threads: (0..2)
                .map(|thread_id| ExecutionProfileThreadEvidence {
                    thread_id,
                    task_context: ExecutionTaskContext::CheckedAtBounds,
                    endpoint_wait: None,
                    preemptive: None,
                })
                .collect(),
            input_rows: None,
            output_so_far: None,
            operator: None,
        }],
        ..no_observations()
    };
    assert!(evidence.is_valid());
    assert_eq!(
        mechanisms(&evidence),
        [message!(
            "view.execution_profile.uneven",
            operator_id = digits(17),
            threads = 2u32,
            minimum = digits(0),
            maximum = digits("9007199254740993")
        )]
    );
    let output = &mut evidence.nodes[0].rows_returned;
    output.interpreted = 1;
    output.minimum = output.maximum;
    assert!(evidence.is_valid());
    assert_eq!(mechanisms(&evidence), [message!("view.execution_profile.no_pattern")]);
    assert!(
        limitations(&evidence, ExecutionProfileAvailability::Observed, SourceState::Collected)
            .contains(&message!("view.execution_profile.counters_unknown"))
    );
}

/// One thread of one operator whose worker nobody could check.
fn unchecked_thread() -> CurrentExecutionProfileEvidence {
    let range = ExecutionThreadRange { observed: 1, interpreted: 0, negative: 0, minimum: None, maximum: None };
    CurrentExecutionProfileEvidence {
        profile_rows: 1,
        profile_nodes: 1,
        nodes: vec![ExecutionProfileNodeEvidence {
            node_id: 3,
            rows_returned: range.clone(),
            estimated_rows: range.clone(),
            rows_read: range.clone(),
            elapsed_ms: range.clone(),
            physical_reads: range.clone(),
            spill_write_pages: range,
            threads: vec![ExecutionProfileThreadEvidence {
                thread_id: 1,
                task_context: ExecutionTaskContext::Unavailable,
                endpoint_wait: None,
                preemptive: None,
            }],
            input_rows: None,
            output_so_far: None,
            operator: None,
        }],
        ..no_observations()
    }
}

#[test]
fn hidden_workers_are_named_with_the_right_that_shows_them() {
    let hidden = message!("view.execution_profile.workers_hidden");
    let unverified = message!("view.execution_profile.task_unverified");
    let right = crate::activity::reads::visibility::missing_right();
    let said = |evidence: &CurrentExecutionProfileEvidence| {
        let messages = limitations(evidence, ExecutionProfileAvailability::Observed, SourceState::Collected);
        [&hidden, &right, &unverified].map(|message| messages.contains(message))
    };
    let mut evidence = unchecked_thread();
    assert!(evidence.is_valid());
    assert_eq!(said(&evidence), [false, false, true]);
    evidence.workers_hidden = true;
    assert!(evidence.is_valid());
    assert_eq!(said(&evidence), [true, true, false]);

    evidence.nodes[0].threads[0].task_context = ExecutionTaskContext::CheckedAtBounds;
    assert!(!evidence.is_valid(), "a hidden worker can't have been checked");
    let limited = CurrentExecutionProfileEvidence { tasks_limited: true, ..unchecked_thread() };
    assert!(limited.is_valid());
    assert!(!CurrentExecutionProfileEvidence { workers_hidden: true, ..limited }.is_valid());
}

#[test]
fn a_refused_profile_says_so_and_names_the_right() {
    let right = crate::activity::reads::visibility::missing_right();
    let words = |reason| -> Vec<_> {
        let profiles = ExecutionProfileAvailability::Unavailable { reason };
        no_observations().incident_history_words(profiles, SourceState::Collected).collect()
    };
    let denied = words(MssqlExecutionProfilesUnavailable::PermissionDenied);
    assert_eq!(denied[0], message!("view.execution_profile.denied"));
    assert!(denied.contains(&right));
    let hidden = words(MssqlExecutionProfilesUnavailable::MetadataHidden);
    assert_eq!(hidden[0], message!("view.execution_profile.unavailable"));
    assert!(!hidden.contains(&right));
}

#[test]
fn only_a_plan_without_a_known_finished_run_says_that_there_is_no_average_and_why() {
    let refusal = SourceRefusal::missing_right(rights::FINISHED_RUNS.named);
    let not_known = [MssqlRunsMissing::Refused { refusal }, MssqlRunsMissing::NotInTime { limit_ms: 1000 }];
    let not_known = not_known.map(|missing| (false, missing.words(), Some(missing)));
    let all = [(false, vec![], None), (true, vec![crate::request_work::no_finished_run()], None)];
    let of_all = all.iter().chain(&not_known).flat_map(|(_, words, _)| words).cloned().collect::<Vec<_>>();
    for (no_finished_run, words, runs_missing) in all.into_iter().chain(not_known) {
        let evidence = CurrentExecutionProfileEvidence { no_finished_run, runs_missing, ..unchecked_thread() };
        assert!(evidence.is_valid());
        let said: Vec<_> =
            evidence.incident_history_words(ExecutionProfileAvailability::Observed, SourceState::Collected).collect();
        assert_eq!(said[1..][..words.len()], words, "it comes first, before how the numbers were read");
        assert_eq!(said.iter().filter(|word| of_all.contains(word)).count(), words.len());
    }
}

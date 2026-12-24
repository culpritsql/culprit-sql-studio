use super::super::{
    ExecutionProfileNodeEvidence, ExecutionProfileThreadEvidence, ExecutionThreadRange,
    MssqlExecutionOperatorsUnavailable, MssqlExecutionProfilesUnavailable, ParallelOperatorContextGap,
};
use super::*;

fn no_observations() -> CurrentExecutionProfileEvidence {
    CurrentExecutionProfileEvidence {
        profile_rows: 0,
        profile_nodes: 0,
        profiles_limited: false,
        tasks_limited: false,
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
        limitations(&evidence, SourceState::Collected).contains(&message!("view.execution_profile.counters_unknown"))
    );
}

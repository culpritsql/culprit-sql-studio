//! Qualification and disclosure of measured client work independent of native session evidence.
use crate::restrict_read_templates;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable, digest};
use culprit_protocol::{CollectionStop, ReadQueryMetrics, ReadStopCount};

fn sample_metric(sql_tag: &str, statement: DefinitionPayload) -> ReadQueryMetrics {
    ReadQueryMetrics {
        template_id: digest(sql_tag.as_bytes()),
        statement,
        completed_tasks: 3,
        failures: 1,
        timeouts: 1,
        cancellations: 0,
        unconfirmed_cancellations: 0,
        stop_causes: vec![ReadStopCount { reason: CollectionStop::TimedOut, tasks: 1 }],
        rows_decoded: "42".into(),
        charged_value_bytes: "1024".into(),
        client_elapsed_ms: 12.5,
    }
}

#[test]
fn restrict_read_templates_handles_empty_input() {
    assert!(restrict_read_templates(&[]).is_empty());
}

#[test]
fn restrict_read_templates_replaces_available_statements_and_preserves_counters_and_unavailable_reasons() {
    let canary = "secret_canary_template_sql_42";
    let available =
        sample_metric("available", DefinitionPayload::from_redacted_text(format!("SELECT /* culprit */ '{canary}'")));
    let unavailable_reasons = [
        PayloadUnavailable::Missing,
        PayloadUnavailable::Restricted,
        PayloadUnavailable::Encrypted,
        PayloadUnavailable::Oversized,
        PayloadUnavailable::RedactionFailed,
        PayloadUnavailable::NotCollected,
        PayloadUnavailable::SourceUnavailable,
    ];
    let mut input = vec![available.clone()];
    for (index, reason) in unavailable_reasons.iter().copied().enumerate() {
        input.push(sample_metric(&format!("unavailable-{index}"), DefinitionPayload::Unavailable { reason }));
    }

    let restricted = restrict_read_templates(&input);
    assert_eq!(restricted.len(), input.len());

    // Available statement becomes Unavailable { reason: Restricted } without retaining SQL text.
    assert_eq!(restricted[0].statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted });
    assert_eq!(restricted[0].template_id, available.template_id);
    assert_eq!(restricted[0].completed_tasks, available.completed_tasks);
    assert_eq!(restricted[0].failures, available.failures);
    assert_eq!(restricted[0].timeouts, available.timeouts);
    assert_eq!(restricted[0].cancellations, available.cancellations);
    assert_eq!(restricted[0].unconfirmed_cancellations, available.unconfirmed_cancellations);
    assert_eq!(restricted[0].stop_causes, available.stop_causes);
    assert_eq!(restricted[0].rows_decoded, available.rows_decoded);
    assert_eq!(restricted[0].charged_value_bytes, available.charged_value_bytes);
    assert_eq!(restricted[0].client_elapsed_ms, available.client_elapsed_ms);

    // Pre-existing Unavailable reasons are preserved verbatim, not rewritten to Restricted.
    for (offset, reason) in unavailable_reasons.iter().copied().enumerate() {
        assert_eq!(restricted[offset + 1], input[offset + 1]);
        assert_eq!(restricted[offset + 1].statement, DefinitionPayload::Unavailable { reason });
    }

    let encoded = serde_json::to_string(&restricted).unwrap();
    assert!(!encoded.contains(canary));
    assert!(!encoded.contains("SELECT"));
    assert!(encoded.contains(&available.template_id));
    // Input slice remains untouched.
    assert!(input[0].statement.is_available());
}

#[test]
fn cost_accepts_only_positive_settled_work_within_both_limits() {
    let metric = |name| ReadQueryMetrics {
        failures: 0,
        timeouts: 0,
        stop_causes: vec![],
        ..sample_metric(name, DefinitionPayload::from_redacted_text("SELECT 1".into()))
    };
    let mut measured = [metric("first"), metric("second")];
    let budget = culprit_protocol::CollectionBudget {
        max_queries: 6,
        total_bytes: 2048,
        page_bytes: 1024,
        ..Default::default()
    };
    let accepts =
        |active, untracked, rows: &[ReadQueryMetrics]| crate::client_cost_fits(None, active, untracked, rows, &budget);
    assert!(accepts(0, 0, &measured));
    assert!(!accepts(1, 0, &measured));
    assert!(!accepts(0, 1, &measured));
    assert!(!accepts(0, 0, &[]));
    measured[0].completed_tasks = 0;
    assert!(!accepts(0, 0, &measured));
    measured[0].completed_tasks = 4;
    assert!(!accepts(0, 0, &measured));
    measured[0] = metric("first");
    for charge in ["1025".to_string(), u64::MAX.to_string(), "unknown".to_string()] {
        measured[0].charged_value_bytes = charge;
        assert!(!accepts(0, 0, &measured));
    }
    measured[0] = metric("first");
    measured[0].unconfirmed_cancellations = 1;
    assert!(!accepts(0, 0, &measured));
}

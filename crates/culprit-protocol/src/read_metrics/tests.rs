//! Qualification and disclosure of measured client work independent of native session evidence.
use super::{client_cost_fits, restrict_read_templates};
use crate::{CollectionStop, ReadQueryMetrics, ReadStopCount, StatementTiming};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable, digest};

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
        rows_decoded: culprit_model::Counter::new(42),
        charged_value_bytes: culprit_model::Counter::new(1024),
        client_elapsed_ms: 12.5,
        slowest: None,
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
    let budget = crate::CollectionBudget { max_queries: 6, total_bytes: 2048, page_bytes: 1024, ..Default::default() };
    let accepts =
        |active, untracked, rows: &[ReadQueryMetrics]| client_cost_fits(None, active, untracked, rows, &budget);
    assert!(accepts(0, 0, &measured));
    assert!(!accepts(1, 0, &measured));
    assert!(!accepts(0, 1, &measured));
    assert!(!accepts(0, 0, &[]));
    measured[0].completed_tasks = 0;
    assert!(!accepts(0, 0, &measured));
    measured[0].completed_tasks = 4;
    assert!(!accepts(0, 0, &measured));
    measured[0] = metric("first");
    for charge in [1025, u64::MAX] {
        measured[0].charged_value_bytes = culprit_model::Counter::new(charge);
        assert!(!accepts(0, 0, &measured));
    }
    measured[0] = metric("first");
    measured[0].unconfirmed_cancellations = 1;
    assert!(!accepts(0, 0, &measured));
}

#[test]
fn a_last_row_never_comes_before_the_first_and_a_time_is_never_negative() {
    let timing = |first_row_ms, last_row_ms| StatementTiming { first_row_ms, last_row_ms, round_trip_ms: Some(0.5) };
    for (first, last, valid) in [
        (None, None, true),
        (Some(900.0), None, true),
        (None, Some(3.0), true),
        (Some(3.0), Some(3.0), true),
        (Some(3.1), Some(3.0), false),
        (Some(-1.0), None, false),
        (None, Some(f64::NAN), false),
    ] {
        assert_eq!(timing(first, last).is_valid(), valid, "{first:?} {last:?}");
    }
}

#[test]
fn a_shortage_on_any_page_keeps_its_own_scope_without_claiming_room() {
    use super::ReadLoads;
    use culprit_model::{
        LimitedResource::Workers,
        MeasuredLoad,
        MeasurementScope::{Database, Pool},
        error::PressureReading,
    };
    let database = MeasuredLoad { scope: Database, resource: Workers };
    let pool = MeasuredLoad { scope: Pool, resource: Workers };
    let high = PressureReading {
        scope: Database,
        resource: Some(Workers),
        metric: Some("max_worker_percent".into()),
        value: Some(94.0),
        limit: Some(90.0),
        sample_age_seconds: Some(4),
    };
    let mut measured = ReadLoads::passed(vec![database, pool]);
    measured.record(ReadLoads { passed: Vec::new(), high: vec![high.clone(), high.clone()] });
    measured.record(ReadLoads::passed(vec![database, pool]));
    assert_eq!(measured.passed, [pool]);
    assert_eq!(measured.high.as_slice(), std::slice::from_ref(&high));
    assert!(measured.is_valid());
    measured.passed.push(database);
    assert!(!measured.is_valid());
    measured.passed.clear();
    measured.high.push(high);
    assert!(!measured.is_valid());
    measured.high.pop();
    measured.high[0].value = Some(89.0);
    assert!(!measured.is_valid());
    measured.high[0].value = None;
    assert!(!measured.is_valid());
}

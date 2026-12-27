use crate::telemetry::{ReadWorkMetrics, ReadWorkSummary};
use culprit_model::{
    error_detail::CollectionStop,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
};
use culprit_protocol::{ReadQueryMetrics, ReadStopCount};

fn single_stop(reason: CollectionStop) -> ReadWorkMetrics {
    let grammar = culprit_portable_roster::builtin_roster()
        .require(&culprit_portable_roster::engine_ids::MSSQL)
        .unwrap()
        .grammar();
    ReadWorkMetrics {
        connection_work: None,
        active_tasks: 0,
        untracked_tasks: 0,
        measured_loads: Default::default(),
        templates: vec![ReadQueryMetrics {
            template_id: digest(b"SELECT @p"),
            statement: DefinitionPayload::sql_with_grammar("SELECT N'private-stop-cause-canary'", grammar),
            completed_tasks: 1,
            failures: 1,
            timeouts: u32::from(reason == CollectionStop::TimedOut),
            cancellations: u32::from(reason == CollectionStop::Cancelled),
            unconfirmed_cancellations: 0,
            stop_causes: vec![ReadStopCount { reason, tasks: 1 }],
            rows_decoded: culprit_model::Counter::new(0),
            charged_value_bytes: culprit_model::Counter::new(0),
            client_elapsed_ms: 1.0,
            slowest: None,
        }],
        native_session_work: None,
    }
}

fn aggregate() -> ReadWorkMetrics {
    let grammar = culprit_portable_roster::builtin_roster()
        .require(&culprit_portable_roster::engine_ids::MSSQL)
        .unwrap()
        .grammar();
    ReadWorkMetrics {
        connection_work: None,
        active_tasks: 0,
        untracked_tasks: 0,
        measured_loads: Default::default(),
        templates: vec![ReadQueryMetrics {
            template_id: digest(b"SELECT @p"),
            statement: DefinitionPayload::sql_with_grammar("SELECT N'private-stop-cause-canary'", grammar),
            completed_tasks: 8,
            failures: 7,
            timeouts: 2,
            cancellations: 1,
            unconfirmed_cancellations: 2,
            stop_causes: vec![
                ReadStopCount { reason: CollectionStop::ByteLimit, tasks: 2 },
                ReadStopCount { reason: CollectionStop::RowLimit, tasks: 1 },
                ReadStopCount { reason: CollectionStop::TimedOut, tasks: 1 },
                ReadStopCount { reason: CollectionStop::Cancelled, tasks: 1 },
            ],
            rows_decoded: culprit_model::Counter::new(0),
            charged_value_bytes: culprit_model::Counter::new(0),
            client_elapsed_ms: 8.0,
            slowest: None,
        }],
        native_session_work: None,
    }
}

#[test]
fn a_known_stop_request_does_not_establish_quiescence_or_clear_unconfirmed_work() {
    let mut metrics = single_stop(CollectionStop::ByteLimit);
    assert!(!metrics.has_unconfirmed_work());
    metrics.active_tasks = 1;
    assert!(metrics.has_unconfirmed_work());
    metrics.active_tasks = 0;
    metrics.templates[0].unconfirmed_cancellations = 1;
    assert!(metrics.has_unconfirmed_work());
    assert_eq!(metrics.templates[0].stop_causes[0].reason, CollectionStop::ByteLimit);
}

#[test]
fn malformed_original_stop_counts_cannot_authorize_a_valid_summary() {
    type Alter = fn(&mut ReadQueryMetrics);
    let cases: &[(&str, Alter)] = &[
        ("duplicate", |metric| metric.stop_causes.push(metric.stop_causes[0].clone())),
        ("zero", |metric| metric.stop_causes[0].tasks = 0),
        ("pending", |metric| metric.stop_causes[0].reason = CollectionStop::Pending),
        ("settlement", |metric| metric.stop_causes[0].reason = CollectionStop::CancellationUnconfirmed),
        ("too many failures", |metric| metric.stop_causes[0].tasks = metric.failures + 1),
        ("sum exceeds failures", |metric| metric.failures = 4),
        ("wide sum", |metric| {
            metric.completed_tasks = u32::MAX;
            metric.failures = u32::MAX;
            metric.stop_causes[0].tasks = u32::MAX;
            metric.stop_causes[1].tasks = u32::MAX;
        }),
        ("timeout without counter", |metric| metric.timeouts = 0),
        ("caller cancellation without counter", |metric| metric.cancellations = 0),
    ];
    for (name, alter) in cases {
        let mut metrics = aggregate();
        alter(&mut metrics.templates[0]);
        assert!(!metrics.is_valid(), "{name}");
        assert!(metrics.summary(None).is_err(), "{name}");
    }
}

#[test]
fn required_typed_causes_reject_missing_fields_and_unknown_reasons() {
    let metrics = aggregate();
    let mut raw = serde_json::to_value(&metrics).unwrap();
    raw["templates"][0].as_object_mut().unwrap().remove("stop_causes");
    assert!(serde_json::from_value::<ReadWorkMetrics>(raw).is_err());
    let mut raw = serde_json::to_value(&metrics).unwrap();
    raw["templates"][0]["stop_causes"][0]["reason"] = serde_json::json!("private-native-error-text");
    assert!(serde_json::from_value::<ReadWorkMetrics>(raw).is_err());
}

#[test]
fn public_summary_keeps_exact_stop_causes_without_source_sql_or_a_new_settlement_claim() {
    let metrics = aggregate();
    let summary = metrics.summary(None).unwrap();
    assert_eq!(summary.templates[0].stop_causes, metrics.templates[0].stop_causes);
    assert_eq!(summary.templates[0].unconfirmed_cancellations, 2);
    let public = serde_json::to_string(&summary).unwrap();
    assert!(public.contains("byte-limit"));
    assert!(!public.contains("private-stop-cause-canary"));
    assert!(matches!(
        summary.templates[0].statement,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted }
    ));
}

#[test]
fn curated_work_summary_shares_counter_validation_but_refuses_any_available_sql_preview_on_replay() {
    let metrics = aggregate();
    let summary = metrics.summary(None).unwrap();
    assert!(summary.is_valid());
    let decoded: ReadWorkSummary = serde_json::from_slice(&serde_json::to_vec(&summary).unwrap()).unwrap();
    assert!(decoded.is_valid());
    assert_eq!(decoded, summary);
    let mut preview = summary.clone();
    preview.templates[0].statement = metrics.templates[0].statement.clone();
    assert!(preview.templates[0].statement.is_available());
    assert!(!preview.is_valid());
    let mut malformed = serde_json::to_value(&summary).unwrap();
    malformed["templates"][0]["rows_decoded"] = "18446744073709551616".into();
    assert!(serde_json::from_value::<ReadWorkSummary>(malformed).is_err());
}

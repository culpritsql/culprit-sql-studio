use super::fixture::{after_shutdown, metadata_stages};
use super::*;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable, digest};
use culprit_protocol::ReadQueryMetrics;
use culprit_protocol::read_metrics::ClientReadMetrics;
use serde_json::json;

#[test]
fn completed_empty_catalog_keeps_zero_rows_and_its_exact_native_template() {
    let metric = ReadQueryMetrics {
        template_id: digest(crate::query_store::reads::catalog_sql::REPLICAS.as_bytes()),
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        completed_tasks: 1,
        failures: 0,
        timeouts: 0,
        cancellations: 0,
        unconfirmed_cancellations: 0,
        stop_causes: vec![],
        rows_decoded: culprit_model::Counter::new(0),
        charged_value_bytes: culprit_model::Counter::new(0),
        client_elapsed_ms: 0.5,
        slowest: None,
    };
    let metrics = ClientReadMetrics {
        connection_work: None,
        active_tasks: 0,
        untracked_tasks: 0,
        measured_loads: Default::default(),
        templates: vec![metric.clone()],
    };
    let stages = metadata_stages(Some(&metrics));
    assert_eq!(stages["replica_catalog"]["read_metrics"], json!(metric));
    assert!(stages["layout"]["read_metrics"].is_null(), "absent metric is not a successful zero-row read");
    let unknown = metadata_stages(None);
    assert!(unknown["replica_catalog"]["read_metrics"].is_null());
    assert_eq!(unknown["replica_catalog"]["template_id"], stages["replica_catalog"]["template_id"]);
}

#[test]
fn settled_failure_preserves_original_detail_and_unconfirmed_close_remains_distinct() {
    let original = CollectionStop::SourceChanged.error();
    let settled = after_shutdown(original.clone(), SourceShutdown::Quiescent);
    assert_eq!(settled.code, original.code);
    assert_eq!(settled.detail, original.detail);
    let unconfirmed = after_shutdown(original, SourceShutdown::Unconfirmed);
    assert_eq!(unconfirmed.detail, CollectionStop::CancellationUnconfirmed.error().detail);
}

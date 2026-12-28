use crate::adapter_conformance::adx::test_support::{Queries, Reply, returned};
use culprit_core::evidence::CommittedRange;
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::{CollectionStop, DeliveryProblem},
    native_counters::{CounterUnit, NativeCounterSample},
    resources::{ResourceLimitBasis, ResourceUnit},
    runtime_measurement::MeasurementValue,
};
use culprit_protocol::TelemetryStream;

use crate::adapter_conformance::store_conformance::{
    StoreMockReplies,
    damaged::{
        Archive, Written, assert_broken_originals_give_nothing, assert_changes_cost_only_themselves,
        assert_one_good_copy_is_enough, damaged_capture,
    },
};
use crate::capture_fixtures::Recovery;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::*;
use culprit_evidence::analytical::indexes::{ProjectionIndexWriter, ProjectionIndexes};
use culprit_evidence::analytical::publication;
use culprit_evidence::analytical::read_store::AnalyticalReadStore;
use culprit_evidence::analytical::test_support::Blobs;
use culprit_evidence::analytical::test_support::retained::Fault;
use culprit_evidence::delivery::recovery::reopen;
use culprit_model::Result;
use culprit_native_collector::collector::analytical::encoding::BatchEncoder;
use culprit_store_adx::catalog::SchemaCatalog;
use culprit_store_adx::evidence::*;
use serde_json::{Value, json};
use std::sync::Arc;

mod activity;
mod cached_runtime;
mod counter_ratios;
mod grant_output;
mod informational;
mod observations;
mod page_server_io;
mod populations;
mod queries;
mod resource_io;
mod source_overhead;
mod suspect_pages;
mod waits;

struct Fixture {
    query: Arc<Queries>,
    catalog: Arc<SchemaCatalog>,
    recovery: Arc<Recovery>,
    range: CommittedRange,
    indexes: Arc<ProjectionIndexes>,
    rows: Vec<Vec<Value>>,
    /// The row of completion that the archive serves. A test may change it.
    publication: Vec<Value>,
    written_publication: Vec<Value>,
}
impl Fixture {
    async fn new(source: CollectionDescription, records: Vec<TelemetryRecord>) -> Self {
        Self::with_read_metrics(source, records, 0, None).await
    }
    async fn with_read_metrics(
        source: CollectionDescription,
        records: Vec<TelemetryRecord>,
        source_queries: u32,
        metrics: Option<ReadWorkMetrics>,
    ) -> Self {
        let catalog = Arc::new(SchemaCatalog::new().unwrap());
        let mut recovery = Recovery::capture("adx:test", catalog.digest(), source, records, 50_000);
        recovery.manifest.source_queries = source_queries;
        recovery.manifest.read_metrics = metrics;
        Self::from_recovery(catalog, Arc::new(recovery)).await
    }
    async fn from_recovery(catalog: Arc<SchemaCatalog>, recovery: Arc<Recovery>) -> Self {
        let range = reopen(recovery.as_ref(), &recovery.manifest.range_id).await.unwrap();
        let indexes = Arc::new(ProjectionIndexWriter::new(Arc::new(Blobs::default())));
        let scratch = tempfile::tempdir().unwrap();
        let encoder = BatchEncoder::new(
            catalog.clone(),
            recovery.clone(),
            scratch.path(),
            std::sync::Arc::new(culprit_core::evidence::NativePublication),
        )
        .unwrap();
        let mut rows = vec![];
        for batch in range.manifest().batches.iter().filter(|batch| batch.delivery_required) {
            let encoded = encoder.encode(&range, &batch.batch_id).await.unwrap();
            indexes.put(&encoded.index_key, &encoded.digests).await.unwrap();
            let schema = catalog.get(batch.stream).unwrap();
            for line in std::fs::read_to_string(encoded.path()).unwrap().lines() {
                rows.push(returned(schema, &serde_json::from_str(line).unwrap()));
            }
        }
        let schema = catalog.publication();
        let input = publication::input(catalog.as_ref(), &range).unwrap();
        let values = schema.project(&input).unwrap();
        let input = serde_json::from_slice(&schema.encode(&values).unwrap()).unwrap();
        let publication = returned(schema, &input);
        *recovery.fault.lock().unwrap() = Fault::Stall;
        Self {
            query: Arc::new(Queries::default()),
            catalog,
            recovery,
            range,
            indexes: indexes.reader(),
            rows,
            written_publication: publication.clone(),
            publication,
        }
    }
    fn reader(&self) -> EvidenceReader {
        culprit_store_adx::evidence::new(self.query.clone(), self.indexes.clone()).unwrap()
    }
    fn replies(&self, pages: Vec<Vec<Vec<Value>>>) {
        self.serve(&self.publication, pages);
    }
    fn rows_for(&self, family: EvidenceFamily) -> Vec<Vec<Value>> {
        self.batch_rows(family).map(|(_, rows)| rows).unwrap_or_default()
    }

    fn batch_rows(&self, family: EvidenceFamily) -> Option<(&str, Vec<Vec<Value>>)> {
        let batch = self.range.manifest().batches.iter().find(|batch| batch.stream == family.stream())?;
        let schema = self.catalog.get(batch.stream).unwrap();
        let column = schema.columns().iter().position(|column| column.name == "BatchId").unwrap();
        let rows =
            self.rows.iter().filter(|row| row[column].as_str() == Some(batch.batch_id.as_str())).cloned().collect();
        Some((&batch.batch_id, rows))
    }

    fn reply_families(&self, families: &[EvidenceFamily], page_rows: usize) {
        self.replies(vec![]);
        let mut replies = self.query.replies.lock().unwrap();
        for &family in families {
            if let Some((id, rows)) = self.batch_rows(family)
                && !rows.is_empty()
            {
                replies.push_back(Reply::Batch { id: id.into(), after: 0, page_rows, remaining: rows.into() });
            }
        }
    }
}
impl Archive for Fixture {
    fn written(&self) -> Written<'_> {
        Written {
            range: &self.range,
            recovery: &self.recovery,
            catalog: self.catalog.as_ref(),
            rows: &self.rows,
            completion: &self.written_publication,
        }
    }
    fn completion(&self) -> &[Value] {
        &self.publication
    }
    fn serve(&self, completion: &[Value], pages: Vec<Vec<Vec<Value>>>) {
        AdxMockReplies(self.query.clone()).push(completion.to_vec(), pages);
    }
    fn reader(&self) -> impl std::ops::Deref<Target = EvidenceReader> {
        Box::new(Fixture::reader(self))
    }
}
fn budget() -> EvidenceReadBudget {
    EvidenceReadBudget { timeout_ms: 10_000, ..Default::default() }
}

#[tokio::test]
async fn read_only_pool_evidence_preserves_unknowns_and_never_rereads_native_payloads() {
    let (source, record) = crate::common::collector::pool_history();
    let fixture = Fixture::new(source, vec![record]).await;
    fixture.replies(vec![fixture.rows.clone()]);
    let result = fixture
        .reader()
        .read_capture(&fixture.range, &[EvidenceFamily::ResourceSamples], budget(), None)
        .await
        .unwrap();
    assert!(result.is_read_complete());
    assert_eq!(result.source(), &fixture.range.manifest().source);
    assert_eq!(result.capture(), &fixture.range.manifest().capture);
    assert_eq!(result.metrics().queries, 3);
    assert_eq!(result.records()[0].row_ordinal(), 1);
    let TelemetryRecord::ResourceSample(culprit_core::telemetry::ResourceSampleRecord::Portable(sample)) =
        &result.records()[0].row().record
    else {
        panic!()
    };
    assert!(sample.replica_id.is_none());
    assert_eq!(sample.metrics[0].value, Some(0.0));
    assert!(sample.metrics[1].value.is_none());
    assert_eq!(sample.metrics[2].unit, ResourceUnit::Bytes);
    assert_eq!(sample.metrics[3].scope, culprit_model::MeasurementScope::Server);
    assert_eq!(sample.metrics[3].limit_basis, ResourceLimitBasis::InstanceLimit);
    assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));
    let requests = fixture.query.requests.lock().unwrap();
    assert!(requests.iter().all(|request| !request.text.contains(&fixture.range.manifest().range_id)));
    assert!(requests[2].parameters.contains_key("pRange"));
    assert!(requests[2].parameters.contains_key("pBatch"));
}

#[tokio::test]
async fn native_counter_pages_keep_exact_values_reset_epochs_and_nullable_field_evidence() {
    let (source, records) = crate::common::native_counter_sets();
    let fixture = Fixture::new(source, records).await;
    fixture.replies(fixture.rows.iter().map(|row| vec![row.clone()]).collect());
    let result = fixture
        .reader()
        .read_capture(
            &fixture.range,
            &[EvidenceFamily::OperationalSamples],
            EvidenceReadBudget { page_rows: 1, ..budget() },
            None,
        )
        .await
        .unwrap();
    assert!(result.is_read_complete());
    assert_eq!(result.records().len(), 2);
    assert_eq!(result.metrics().pages, 2);
    for record in result.records() {
        let TelemetryRecord::Operational(observation) = &record.row().record else { panic!() };
        let culprit_core::ObservationBody::CounterSet(set) = &observation.body else { panic!() };
        assert_eq!(set.scope, culprit_model::MeasurementScope::Server);
        assert_eq!(set.counters[0].value, MeasurementValue::count(0));
        assert_eq!(set.counters[1].value, MeasurementValue::count(9_007_199_254_740_993));
        assert_eq!(
            set.counters[1].reset,
            culprit_model::time::ResetMarker::At("2020-01-01T01:00:00.000000001Z".into())
        );
        assert_eq!(set.properties["native_nulls"], "committed_kb");
        assert_eq!(set.properties["unavailable_columns"], "target_kb");
    }
}

#[tokio::test]
async fn complete_readback_preserves_partial_and_unavailable_native_source_coverage() {
    let (mut source, records) = crate::common::native_counter_sets();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    let source_name = snapshot.sources[0].source.clone();
    snapshot.sources[0] = StateSourceCoverage::observed(source_name, records.len() as u32, false);
    snapshot.sources.push(StateSourceCoverage::unavailable(
        "native-restricted-source".into(),
        culprit_model::error::ErrorCode::PermissionDenied,
        None,
    ));
    let expected_source = source.clone();
    let fixture = Fixture::new(source, records).await;
    fixture.replies(vec![fixture.rows.clone()]);
    let result = fixture
        .reader()
        .read_capture(&fixture.range, &[EvidenceFamily::OperationalSamples], budget(), None)
        .await
        .unwrap();
    assert!(result.is_read_complete());
    assert_eq!(result.records().len(), 2);
    assert_eq!(result.source(), &expected_source);
    let SourceObservation::Snapshot { snapshot, .. } = &result.source().observation else { panic!() };
    assert_eq!(snapshot.sources[0].state, culprit_model::coverage::SourceState::Partial);
    assert!(!snapshot.sources[0].complete_scope);
    assert_eq!(snapshot.sources[1].state, culprit_model::coverage::SourceState::Unavailable);
    assert_eq!(snapshot.sources[1].error_code, Some(culprit_model::error::ErrorCode::PermissionDenied));
}

#[tokio::test]
async fn shared_operational_reads_reconstruct_counter_sets_scalars_and_unknown_temp_space_together() {
    let (source, records) = crate::common::shared_operational();
    let fixture = Fixture::new(source, records).await;
    fixture.replies(vec![fixture.rows.clone()]);
    let result = fixture
        .reader()
        .read_capture(&fixture.range, &[EvidenceFamily::OperationalSamples], budget(), None)
        .await
        .unwrap();
    assert!(result.is_read_complete());
    assert_eq!(result.records().len(), 4);
    let mut kinds = std::collections::BTreeSet::new();
    for record in result.records() {
        let TelemetryRecord::Operational(observation) = &record.row().record else { panic!() };
        match &observation.body {
            culprit_core::ObservationBody::CounterSet(set) => {
                kinds.insert("counter-set");
                assert_eq!(set.scope, culprit_model::MeasurementScope::Server);
            }
            culprit_core::ObservationBody::CounterSample(counter) => {
                kinds.insert("counter");
                assert_eq!(counter.value, MeasurementValue::count(0));
                assert_eq!(counter.unit, CounterUnit::Count);
                assert_eq!(counter.scope, culprit_model::MeasurementScope::Server);
            }
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlOperationalSpace(space),
            )) => {
                kinds.insert("space");
                assert_eq!(space.scope, culprit_model::resources::FileScope::Server);
                assert!(space.used_bytes.is_none());
                assert_eq!(space.total_bytes, Some(culprit_model::Counter::new(1_024)));
                assert_eq!(space.parts[0].bytes, Some(culprit_model::Counter::new(0)));
                assert!(space.parts[1].bytes.is_none());
            }
            _ => panic!("unexpected fixture fact"),
        }
    }
    assert_eq!(kinds, std::collections::BTreeSet::from(["counter-set", "counter", "space"]));
}

#[tokio::test]
async fn corrupt_operational_shapes_or_counter_units_cannot_hide_behind_the_native_payload_digest() {
    let (source, records) = crate::common::shared_operational();
    let fixture = Fixture::new(source, records).await;
    let schema = fixture.catalog.get(TelemetryStream::OperationalSamples).unwrap();
    let kind = schema.columns().iter().position(|column| column.name == "FactKind").unwrap();
    let details = schema.columns().iter().position(|column| column.name == "Details").unwrap();
    let native_digest = schema.columns().iter().position(|column| column.name == "NativePayloadDigest").unwrap();
    let counter = fixture.rows.iter().position(|row| row[kind].as_str() == Some("counter-sample")).unwrap();
    for malformed_shape in [true, false] {
        let mut rows = fixture.rows.clone();
        let mut value: Value = serde_json::from_str(rows[counter][details].as_str().unwrap()).unwrap();
        if malformed_shape {
            value = json!({});
        } else {
            value["unit"]["kind"] = json!("invalid-native-unit");
        }
        rows[counter][details] = json!(serde_json::to_string(&value).unwrap());
        assert_eq!(rows[counter][native_digest], fixture.rows[counter][native_digest]);
        assert_changes_cost_only_themselves(&fixture, &[EvidenceFamily::OperationalSamples], &rows).await;
    }
}

#[tokio::test]
async fn a_conflicting_row_is_left_out_and_conflicting_completion_heads_are_told_but_identical_retries_collapse() {
    let (source, record) = crate::common::collector::pool_history();
    let fixture = Fixture::new(source, vec![record]).await;
    fixture.replies(vec![vec![fixture.rows[0].clone(), fixture.rows[0].clone()]]);
    let result = fixture
        .reader()
        .read_capture(&fixture.range, &[EvidenceFamily::ResourceSamples], budget(), None)
        .await
        .unwrap();
    assert!(result.is_read_complete());
    assert_eq!(result.records().len(), 1);
    let mut wrong = fixture.rows[0].clone();
    let schema = fixture.catalog.get(TelemetryStream::ResourceSamples).unwrap();
    let column = schema.columns().iter().position(|column| column.name == "Metrics").unwrap();
    wrong[column] = json!("[]");
    assert_one_good_copy_is_enough(&fixture, &[EvidenceFamily::ResourceSamples], &wrong).await;
    let mut wrong = fixture.publication.clone();
    let sequence =
        fixture.catalog.publication().columns().iter().position(|column| column.name == "CaptureSequence").unwrap();
    wrong[sequence] = json!(99);
    let heads = vec![fixture.publication.clone(), wrong];
    let rows = Reply::Rows(fixture.rows.clone());
    fixture.query.replies.lock().unwrap().extend([Reply::Rows(heads), Reply::Audit(0), rows]);
    let uncertain = fixture
        .reader()
        .read_capture(&fixture.range, &[EvidenceFamily::ResourceSamples], budget(), None)
        .await
        .unwrap();
    assert_eq!(uncertain.gaps(), [damaged_capture()]);
    assert_eq!(uncertain.records().len(), 1);
}

#[tokio::test]
async fn missing_rows_proofs_and_publication_are_explicit_unavailability() {
    let (source, record) = crate::common::collector::pool_history();
    let fixture = Fixture::new(source, vec![record]).await;
    fixture.query.replies.lock().unwrap().push_back(Reply::Rows(vec![]));
    let result = fixture
        .reader()
        .read_capture(&fixture.range, &[EvidenceFamily::ResourceSamples], budget(), None)
        .await
        .unwrap();
    assert!(!result.is_read_complete());
    assert_eq!(result.gaps()[0].reason, EvidenceGapReason::NotPublished);
    fixture.replies(vec![vec![]]);
    let result = fixture
        .reader()
        .read_capture(&fixture.range, &[EvidenceFamily::ResourceSamples], budget(), None)
        .await
        .unwrap();
    assert_eq!(result.gaps()[0].reason, EvidenceGapReason::MissingRows);
    fixture.replies(vec![]);
    let empty_proofs = Arc::new(ProjectionIndexes::new(Arc::new(Blobs::default())));
    let result = culprit_store_adx::evidence::new(fixture.query.clone(), empty_proofs)
        .unwrap()
        .read_capture(&fixture.range, &[EvidenceFamily::ResourceSamples], budget(), None)
        .await
        .unwrap();
    assert_eq!(result.gaps()[0].reason, EvidenceGapReason::ProjectionProofUnavailable);
}

#[tokio::test]
async fn native_nanosecond_precision_cannot_be_reconstructed_from_a_verified_rounded_projection() {
    let (source, mut record) = crate::common::collector::pool_history();
    let TelemetryRecord::ResourceSample(culprit_core::telemetry::ResourceSampleRecord::Portable(sample)) = &mut record
    else {
        panic!()
    };
    sample.at = "2020-01-01T06:00:15.000000001Z".into();
    let fixture = Fixture::new(source, vec![record]).await;
    fixture.replies(vec![fixture.rows.clone()]);
    let result = fixture
        .reader()
        .read_capture(&fixture.range, &[EvidenceFamily::ResourceSamples], budget(), None)
        .await
        .unwrap();
    assert!(!result.is_read_complete());
    assert!(result.records().is_empty());
    assert_eq!(result.gaps()[0].reason, EvidenceGapReason::NativeRepresentationRequired);
}

#[tokio::test]
async fn row_budgets_are_checked_before_querying_and_query_failures_never_become_empty_success() {
    let (source, records) = crate::common::native_counter_sets();
    let fixture = Fixture::new(source, records).await;
    let error = fixture
        .reader()
        .read_capture(
            &fixture.range,
            &[EvidenceFamily::OperationalSamples],
            EvidenceReadBudget { max_rows: 1, ..budget() },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Capacity)));
    assert!(fixture.query.requests.lock().unwrap().is_empty());
    fixture.query.replies.lock().unwrap().push_back(Reply::Failure);
    assert!(
        fixture
            .reader()
            .read_capture(&fixture.range, &[EvidenceFamily::OperationalSamples], budget(), None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn verified_large_details_require_recovery_instead_of_silently_dropping_counter_fields() {
    let (mut source, mut records) = crate::common::native_counter_sets();
    records.truncate(1);
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.records = 1;
    snapshot.sources[0].records = 1;
    let TelemetryRecord::Operational(observation) = &mut records[0] else { panic!() };
    let culprit_core::ObservationBody::CounterSet(set) = &mut observation.body else { panic!() };
    set.counters = (0..128)
        .map(|index| {
            NativeCounterSample::gauge(
                &format!("field_{index}"),
                0,
                CounterUnit::Count,
                culprit_model::MeasurementScope::Server,
                &"o".repeat(512),
                &"n".repeat(512),
            )
        })
        .collect();
    let fixture = Fixture::new(source, records).await;
    fixture.replies(vec![fixture.rows.clone()]);
    let result = fixture
        .reader()
        .read_capture(&fixture.range, &[EvidenceFamily::OperationalSamples], budget(), None)
        .await
        .unwrap();
    assert!(!result.is_read_complete());
    assert!(result.records().is_empty());
    assert_eq!(result.gaps()[0].reason, EvidenceGapReason::DetailInRecovery);
}

#[tokio::test]
async fn a_stalled_read_has_a_whole_operation_deadline_and_cannot_claim_empty_coverage() {
    struct PendingQuery;
    #[async_trait::async_trait]
    impl culprit_store_adx::client::QueryTransport for PendingQuery {
        fn destination(&self) -> &str {
            "adx:test"
        }
        async fn query(
            &self,
            _: culprit_store_adx::client::QueryRequest,
        ) -> Result<culprit_store_adx::response::QueryTable> {
            std::future::pending().await
        }
    }
    let (source, record) = crate::common::collector::pool_history();
    let fixture = Fixture::new(source, vec![record]).await;
    let reader = culprit_store_adx::evidence::new(Arc::new(PendingQuery), fixture.indexes.clone()).unwrap();
    let error = reader
        .read_capture(
            &fixture.range,
            &[EvidenceFamily::ResourceSamples],
            EvidenceReadBudget { timeout_ms: 10, ..budget() },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
}

#[tokio::test]
async fn publication_audit_and_data_queries_share_one_cumulative_wire_budget() {
    let (source, record) = crate::common::collector::pool_history();
    let fixture = Fixture::new(source, vec![record]).await;
    let publication_bytes = serde_json::to_vec(&vec![fixture.publication.clone()]).unwrap().len();
    let audit_bytes = serde_json::to_vec(&vec![vec![json!(0)]]).unwrap().len();
    let data_bytes = serde_json::to_vec(&fixture.rows).unwrap().len();
    fixture.replies(vec![fixture.rows.clone()]);
    let limit = 1024 * 1024;
    let result = fixture
        .reader()
        .read_capture(
            &fixture.range,
            &[EvidenceFamily::ResourceSamples],
            EvidenceReadBudget { page_bytes: limit as u32, max_bytes: limit as u64, ..budget() },
            None,
        )
        .await
        .unwrap();
    assert!(result.is_read_complete());
    assert_eq!(result.metrics().response_bytes, (publication_bytes + audit_bytes + data_bytes) as u64);
    let requests = fixture.query.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].byte_limit, limit);
    assert_eq!(requests[1].byte_limit, limit - publication_bytes);
    assert_eq!(requests[2].byte_limit, limit - publication_bytes - audit_bytes);
}

#[tokio::test]
async fn an_oversized_decoded_response_is_rejected_even_if_a_transport_ignores_its_limit() {
    let (source, record) = crate::common::collector::pool_history();
    let fixture = Fixture::new(source, vec![record]).await;
    let mut oversized = fixture.publication.clone();
    let details =
        fixture.catalog.publication().columns().iter().position(|column| column.name == "SourceDescription").unwrap();
    oversized[details] = json!("x".repeat(1024 * 1024));
    fixture.query.replies.lock().unwrap().push_back(Reply::Rows(vec![oversized]));
    let error = fixture
        .reader()
        .read_capture(
            &fixture.range,
            &[EvidenceFamily::ResourceSamples],
            EvidenceReadBudget { page_bytes: 1024 * 1024, max_bytes: 1024 * 1024, ..budget() },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Capacity)));
    let requests = fixture.query.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].byte_limit, 1024 * 1024);
}

mod boxed_query_history;
mod incident_discovery;
mod instance_resources;
mod query_store_statements;
mod resource_discovery;

struct AdxMockReplies(Arc<Queries>);
impl StoreMockReplies for AdxMockReplies {
    fn push(&self, publication: Vec<Value>, pages: Vec<Vec<Vec<Value>>>) {
        let mut replies = self.0.replies.lock().unwrap();
        replies.push_back(Reply::Rows(vec![publication]));
        replies.push_back(Reply::Audit(0));
        replies.extend(pages.into_iter().map(Reply::Rows));
    }
}

struct StoreHarness;
impl crate::adapter_conformance::store_conformance::StoreEvidenceHarness for StoreHarness {
    const DESTINATION: &'static str = "adx:test";
    const CAPTURE_BUDGET_BYTES: u64 = 50_000;

    fn new_catalog() -> Arc<dyn culprit_evidence::analytical::ProjectionCatalog> {
        Arc::new(SchemaCatalog::new().unwrap())
    }

    fn returned(schema: &dyn culprit_evidence::analytical::RowProjection, row: &Value) -> Vec<Value> {
        schema
            .columns()
            .iter()
            .map(|column| {
                let value = &row[&column.name];
                match column.kind {
                    culprit_store_adx::projection::ScalarType::JsonContainer => {
                        value.as_str().map_or_else(|| json!(""), |text| json!(text))
                    }
                    culprit_store_adx::projection::ScalarType::ExactCounter => {
                        json!(value.as_str().unwrap_or_default())
                    }
                    _ => value.clone(),
                }
            })
            .collect()
    }

    fn timestamp_wire(rfc3339: &str) -> Value {
        json!(rfc3339)
    }

    fn new_reader(indexes: Arc<ProjectionIndexes>) -> (Box<dyn StoreMockReplies>, EvidenceReader) {
        let query = Arc::new(Queries::default());
        let reader = culprit_store_adx::evidence::new(query.clone(), indexes).unwrap();
        (Box::new(AdxMockReplies(query)), reader)
    }
}

mod shared_contract {
    crate::adapter_conformance::store_conformance::analytical_store_conformance_tests!(
        crate::adapter_conformance::adx::evidence::StoreHarness
    );
}

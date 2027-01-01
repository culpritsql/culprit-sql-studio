//! Manufactured immutable warehouse originals for read-only conformance; no collector or native work.
use super::{
    Blobs, JsonProjection,
    retained::{FixtureBinding, OriginalRefusal, Recovery, Row, Source},
};
use crate::analytical::ProjectionCatalog;
use crate::analytical::RowProjection;
use crate::analytical::catalog::PhysicalCatalog;
use crate::analytical::envelope::Envelope;
use crate::analytical::evidence::{EvidenceCapture, EvidenceFamily, EvidenceReadBudget, EvidenceReader};
use crate::analytical::indexes::ExpectedRow;
use crate::analytical::indexes::IndexKey;
use crate::analytical::indexes::ProjectionIndexWriter;
use crate::analytical::indexes::ProjectionIndexes;
use crate::analytical::projection;
use crate::analytical::publication;
use crate::analytical::read_store::AnalyticalReadPage;
use crate::analytical::read_store::AnalyticalReadStore;
use crate::delivery::contract::Contract;
use crate::delivery::object_store::TypedRecoveryReader;
use crate::delivery::object_store::plans::{MAX_PAGE_ROWS, PlanBatch, PlanLine, page_key};
use crate::delivery::object_store::state::CommitIndex;
use crate::delivery::object_store::state::Root;
use crate::delivery::object_store::transport::ObjectReadTransport;
use crate::delivery::range::RangeManifest;
use crate::delivery::recovery::reopen;
use crate::delivery::recovery::{PayloadObject, RangeProof};
use async_trait::async_trait;
use culprit_model::Result;
use culprit_protocol::{ExportedRecord, TelemetryStream};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

pub struct ReadOnlyFixture<F: FixtureBinding> {
    pub contract: Contract,
    pub manifest: RangeManifest<F::Domain>,
    pub objects: Arc<Blobs>,
    pub store: Arc<ReadOnlyStore>,
}
pub struct ReadOnlyStore {
    catalog: Arc<PhysicalCatalog<JsonProjection>>,
    rows: BTreeMap<String, Vec<Vec<Value>>>,
    publications: BTreeMap<String, Vec<Value>>,
    incident_batches: BTreeSet<String>,
    /// Known to the archive only. No capture stands behind them.
    more_incidents: Vec<Vec<Value>>,
    fleet_lookahead: Option<Vec<Value>>,
    fleet_queries: AtomicUsize,
    incident_queries: AtomicUsize,
    row_queries: AtomicUsize,
}
/// The warehouse consumes logical NDJSON. The object reader expects a plan index and its pages.
/// Inline the fixture rows so reading them needs no writer or mutable deduplication directory.
fn store_original(objects: &Blobs, batch: PayloadObject, bytes: Vec<u8>) {
    let mut stored = objects.objects.lock().unwrap();
    let Some(scope) = batch.plan_scope() else {
        stored.insert(batch.object, bytes);
        return;
    };
    let lines = String::from_utf8(bytes).unwrap();
    let rows = lines
        .split_inclusive('\n')
        .map(|line| PlanLine { prefix: line.to_owned(), body: None, suffix: String::new() })
        .collect::<Vec<_>>();
    let pages = rows
        .chunks(MAX_PAGE_ROWS)
        .map(|page| {
            let bytes = serde_json::to_vec(page).unwrap();
            let hash = culprit_model::plan::digest(&bytes);
            stored.insert(page_key(scope, &hash), bytes);
            hash.into()
        })
        .collect();
    stored.insert(batch.object, serde_json::to_vec(&PlanBatch { pages }).unwrap());
}

impl<F: FixtureBinding> ReadOnlyFixture<F> {
    /// Build a deliberately misbound original for rejection tests only.
    pub async fn capture_selected_for_foreign_owner_refusal(
        source: Source<F>,
        rows: Vec<Row<F>>,
        sequence: u64,
        at: &str,
        families: &[EvidenceFamily],
    ) -> EvidenceCapture<F::Domain> {
        Self::capture_selected_for_refusal(source, rows, sequence, at, families, OriginalRefusal::ForeignOwner).await
    }

    pub async fn capture_selected_for_refusal(
        source: Source<F>,
        rows: Vec<Row<F>>,
        sequence: u64,
        at: &str,
        families: &[EvidenceFamily],
        expected: OriginalRefusal,
    ) -> EvidenceCapture<F::Domain> {
        let until = Self::fixture_until(at);
        let fixture = Self::capture_after(None, source, rows, sequence, at, &until, Some(expected)).await;
        let recovery =
            TypedRecoveryReader::<F::Domain>::open(fixture.transport(), fixture.contract.clone()).await.unwrap();
        let range = reopen(&recovery, &fixture.manifest.range_id).await.unwrap();
        let reader = EvidenceReader::new(fixture.store.clone(), Arc::new(ProjectionIndexes::new(fixture.transport())));
        let refusal = reader
            .read_capture(&range, families, EvidenceReadBudget::default(), Some(&recovery))
            .await
            .err()
            .expect("a current reader must reject the historical original");
        EvidenceCapture::rejected_original(&range, families, &refusal, expected, &recovery).await
    }

    /// Seal one second of observations and read the selected families through normal recovery.
    pub async fn capture_selected(
        source: Source<F>,
        rows: Vec<Row<F>>,
        sequence: u64,
        at: &str,
        families: &[EvidenceFamily],
    ) -> EvidenceCapture<F::Domain> {
        Self::capture_selected_with_budget(source, rows, sequence, at, families, EvidenceReadBudget::default()).await
    }

    pub async fn capture_selected_with_budget(
        source: Source<F>,
        rows: Vec<Row<F>>,
        sequence: u64,
        at: &str,
        families: &[EvidenceFamily],
        budget: EvidenceReadBudget,
    ) -> EvidenceCapture<F::Domain> {
        let until = Self::fixture_until(at);
        let fixture = Self::capture_at(source, rows, sequence, at, &until).await;
        fixture.read_selected(families, budget).await
    }

    fn fixture_until(at: &str) -> String {
        (culprit_model::parse_utc_instant(at).unwrap() + chrono::Duration::seconds(1)).to_rfc3339()
    }

    /// Reopen the sealed original with the caller’s selection and read limits.
    pub async fn read_selected(
        &self,
        families: &[EvidenceFamily],
        budget: EvidenceReadBudget,
    ) -> EvidenceCapture<F::Domain> {
        let recovery = TypedRecoveryReader::<F::Domain>::open(self.transport(), self.contract.clone()).await.unwrap();
        let range = reopen(&recovery, &self.manifest.range_id).await.unwrap();
        EvidenceReader::new(self.store.clone(), Arc::new(ProjectionIndexes::new(self.transport())))
            .read_capture(&range, families, budget, Some(&recovery))
            .await
            .unwrap()
    }

    pub async fn capture(source: Source<F>, records: Vec<Row<F>>) -> Self {
        Self::capture_at(source, records, 770_001, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z").await
    }
    /// Independent originals supply their sequence and acquisition clocks before immutable proofs are created.
    pub async fn capture_at(
        source: Source<F>,
        records: Vec<Row<F>>,
        sequence: u64,
        collected_from: &str,
        collected_until: &str,
    ) -> Self {
        Self::capture_after(None, source, records, sequence, collected_from, collected_until, None).await
    }

    /// Seal an original rejected by admitted export so the reader can check its owner.
    pub async fn capture_for_foreign_owner_refusal_at(
        source: Source<F>,
        records: Vec<Row<F>>,
        sequence: u64,
        collected_from: &str,
        collected_until: &str,
    ) -> Self {
        Self::capture_after(
            None,
            source,
            records,
            sequence,
            collected_from,
            collected_until,
            Some(OriginalRefusal::ForeignOwner),
        )
        .await
    }

    pub async fn append(
        &self,
        source: Source<F>,
        records: Vec<Row<F>>,
        sequence: u64,
        collected_from: &str,
        collected_until: &str,
    ) -> Self {
        Self::capture_after(Some(self), source, records, sequence, collected_from, collected_until, None).await
    }

    async fn capture_after(
        previous: Option<&Self>,
        source: Source<F>,
        records: Vec<Row<F>>,
        sequence: u64,
        collected_from: &str,
        collected_until: &str,
        refusal: Option<OriginalRefusal>,
    ) -> Self {
        let catalog = Arc::new(PhysicalCatalog::<JsonProjection>::new().unwrap());
        let destination = "boundary:warehouse";
        let native = match refusal {
            Some(expected) => {
                Recovery::<F>::capture_for_refusal(expected, destination, catalog.digest(), source, records, sequence)
            }
            None => Recovery::<F>::capture(destination, catalog.digest(), source, records, sequence),
        };
        let mut manifest = native.manifest;
        manifest.collected_from = collected_from.into();
        manifest.collected_until = collected_until.into();
        manifest.validate().unwrap();
        let objects = Arc::new(Blobs::default());
        let mut root = if let Some(previous) = previous {
            let copied = previous.objects.objects.lock().unwrap().clone();
            let root = serde_json::from_slice::<Root>(&copied["recovery.json"]).unwrap();
            *objects.objects.lock().unwrap() = copied;
            root
        } else {
            Root::new(manifest.contract.clone()).unwrap()
        };
        root.epoch = 1;
        root.token = Some("controlled-writer".into());
        let high_sequence = manifest.capture.revision.as_ref().unwrap().sequence.parse().unwrap();
        assert!(high_sequence > root.high_sequence);
        let index = CommitIndex {
            store_id: root.store_id.clone(),
            order: root.indexed_order + 1,
            range_id: manifest.range_id.clone(),
            manifest_digest: manifest.digest().unwrap(),
            high_sequence,
            previous: root.head.as_ref().map(|previous| previous.range_id.clone()),
        };
        root.high_sequence = high_sequence;
        root.indexed_order = index.order;
        root.head = Some(index.clone());
        root.validate(&manifest.contract).unwrap();
        {
            let mut stored = objects.objects.lock().unwrap();
            stored.insert("recovery.json".into(), serde_json::to_vec(&root).unwrap());
            stored.insert(index.manifest_key(), serde_json::to_vec(&manifest).unwrap());
            stored.insert(index.range_key(), serde_json::to_vec(&index).unwrap());
            stored.insert(index.order_key(), serde_json::to_vec(&index).unwrap());
        }
        // Every store-bound proof uses the same committed namespace as the actual read-only owner.
        let recovery =
            TypedRecoveryReader::<F::Domain>::open(objects.clone(), manifest.contract.clone()).await.unwrap();
        let range = reopen(&recovery, &manifest.range_id).await.unwrap();
        let indexes = ProjectionIndexWriter::new(objects.clone());
        let mut rows = previous.map(|previous| previous.store.rows.clone()).unwrap_or_default();
        let mut incident_batches = previous.map(|previous| previous.store.incident_batches.clone()).unwrap_or_default();
        for batch in &range.manifest().batches {
            if !batch.delivery_required {
                continue;
            }
            let schema = catalog.get(batch.stream).unwrap();
            let bytes = &native.objects[&batch.object];
            let native = bytes
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
                .map(|line| serde_json::from_slice::<ExportedRecord<Row<F>>>(line).unwrap())
                .collect::<Vec<_>>();
            let envelope = Envelope::committed(&range, &batch.batch_id).unwrap();
            let projected = native
                .iter()
                .enumerate()
                .map(|(i, row)| schema.project(&envelope.fixture_input(i + 1, row, refusal).unwrap()).unwrap())
                .collect::<Vec<_>>();
            let digests = projected
                .iter()
                .map(|row| {
                    ExpectedRow::new(projection::digest(row).unwrap(), schema.encode(row).unwrap().len()).unwrap()
                })
                .collect::<Vec<_>>();
            indexes
                .put(&IndexKey::for_batch(&range, &batch.batch_id, schema.digest()).unwrap(), &digests)
                .await
                .unwrap();
            let returned = projected.iter().map(|row| physical_values(schema, row)).collect();
            rows.insert(batch.batch_id.clone(), returned);
            if batch.stream == TelemetryStream::DerivedIncidents {
                incident_batches.insert(batch.batch_id.clone());
            }
        }
        let mut payloads = native.objects;
        for batch in manifest.batches.iter().filter(|batch| batch.bytes != 0) {
            let bytes = payloads.remove(&batch.object).expect("a sealed original for each nonempty batch");
            store_original(&objects, PayloadObject::from(batch), bytes);
        }
        let publication =
            catalog.publication().project(&publication::input(catalog.as_ref(), &range).unwrap()).unwrap();
        let publication = physical_values(catalog.publication(), &publication);
        let mut publications = previous.map(|previous| previous.store.publications.clone()).unwrap_or_default();
        publications.insert(manifest.range_id.clone(), publication);
        Self {
            contract: manifest.contract.clone(),
            manifest,
            objects,
            store: Arc::new(ReadOnlyStore {
                catalog,
                rows,
                publications,
                incident_batches,
                more_incidents: vec![],
                fleet_lookahead: None,
                fleet_queries: AtomicUsize::new(0),
                incident_queries: AtomicUsize::new(0),
                row_queries: AtomicUsize::new(0),
            }),
        }
    }
    /// Simulate one more discovery hint followed by an empty next page. Only the first hint is reopened.
    pub fn with_fleet_lookahead(mut self) -> Self {
        let store = Arc::get_mut(&mut self.store).unwrap();
        let mut hint = store.publications[&self.manifest.range_id].clone();
        let resource =
            store.catalog.publication().columns().iter().position(|column| column.name == "ResourceId").unwrap();
        hint[resource] = Value::String("f".repeat(64));
        store.fleet_lookahead = Some(hint);
        self
    }

    /// So many more open incidents, of this kind of resource with this key. The archive returns them before all others.
    pub fn with_more_open_incidents(mut self, resource_kind: &str, key: &str, count: usize) -> Self {
        let store = Arc::get_mut(&mut self.store).unwrap();
        let columns = store.catalog.get(TelemetryStream::DerivedIncidents).unwrap().columns();
        let place = |name: &str| columns.iter().position(|column| column.name == name).unwrap();
        let [episode, kind, selector] = ["EpisodeId", "ResourceKind", "DatabaseSelector"].map(place);
        let known = store.incident_batches.iter().flat_map(|batch| &store.rows[batch]).next().unwrap();
        let more = (0..count).map(|number| {
            let mut row = known.clone();
            row[episode] = format!("{number:064x}").into();
            row[kind] = resource_kind.into();
            row[selector] = key.into();
            row
        });
        store.more_incidents = more.collect();
        self
    }

    pub fn transport(&self) -> Arc<dyn ObjectReadTransport> {
        self.objects.clone()
    }
}
impl ReadOnlyStore {
    /// The publications of the database that a question about a window names.
    fn published(
        &self,
        request: &crate::analytical::evidence::PublishedResourceQuery,
    ) -> Vec<serde_json::Map<String, Value>> {
        let database = request.database.as_ref().map(|database| database.key());
        let publications =
            self.publications.values().map(|row| self.catalog.publication().logical_values(row).unwrap());
        publications.filter(|values| values["DatabaseSelector"].as_str() == database).collect()
    }
    pub fn fleet_queries(&self) -> usize {
        self.fleet_queries.load(Ordering::SeqCst)
    }
    pub fn incident_queries(&self) -> usize {
        self.incident_queries.load(Ordering::SeqCst)
    }
    pub fn row_queries(&self) -> usize {
        self.row_queries.load(Ordering::SeqCst)
    }
}

// The query result contains physical cells, not the logical input used to compute its immutable projection digest.
pub(super) fn physical_values(schema: &dyn RowProjection, projected: &[Value]) -> Vec<Value> {
    let object: Map<String, Value> = serde_json::from_slice(&schema.encode(projected).unwrap()).unwrap();
    schema.columns().iter().map(|column| object[&column.name].clone()).collect()
}

#[async_trait]
impl AnalyticalReadStore for ReadOnlyStore {
    fn destination(&self) -> &str {
        "boundary:warehouse"
    }
    fn catalog(&self) -> Arc<dyn ProjectionCatalog> {
        self.catalog.clone()
    }
    fn logical_values(&self, stream: TelemetryStream, row: &[Value]) -> Result<Map<String, Value>> {
        self.catalog.get(stream)?.logical_values(row)
    }
    async fn audit_membership(&self, _: &dyn RangeProof, _: usize) -> Result<usize> {
        Ok(2)
    }
    async fn rows(
        &self,
        _: &dyn RangeProof,
        batch: &str,
        after: usize,
        until: usize,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        self.row_queries.fetch_add(1, Ordering::SeqCst);
        let rows = self.rows.get(batch).unwrap()[after..until].to_vec();
        let response_bytes = serde_json::to_vec(&rows).unwrap().len();
        Ok(AnalyticalReadPage { rows, response_bytes })
    }
    async fn publication_rows(&self, range: &dyn RangeProof, _: usize) -> Result<AnalyticalReadPage> {
        let rows = vec![self.publications[range.range_id()].clone()];
        let response_bytes = serde_json::to_vec(&rows).unwrap().len();
        Ok(AnalyticalReadPage { rows, response_bytes })
    }
    async fn window_analyses(
        &self,
        contract: &Contract,
        request: &crate::analytical::evidence::PublishedResourceQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        request.validate(contract)?;
        let rows = |batch: &str, stream: TelemetryStream| {
            let schema = self.catalog.get(stream).unwrap();
            self.rows.get(batch).into_iter().flatten().map(|row| schema.logical_values(row).unwrap()).collect()
        };
        Ok(super::window_analyses(&self.published(request), rows, request))
    }
    async fn window_arrival(
        &self,
        contract: &Contract,
        request: &crate::analytical::evidence::PublishedResourceQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        request.validate(contract)?;
        Ok(super::window_arrival(&self.published(request), request))
    }
    async fn window_parts(
        &self,
        contract: &Contract,
        request: &crate::analytical::evidence::WindowPartsQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        request.validate(contract)?;
        Ok(super::window_parts(&self.published(&request.window), request))
    }
    async fn incident_candidates(
        &self,
        contract: &Contract,
        request: &crate::analytical::evidence::IncidentDiscoveryRequest,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        self.incident_queries.fetch_add(1, Ordering::SeqCst);
        request.validate()?;
        let schema = self.catalog.get(TelemetryStream::DerivedIncidents)?;
        let known = self.incident_batches.iter().flat_map(|batch| &self.rows[batch]).chain(&self.more_incidents);
        let known = known.map(|row| (row, schema.logical_values(row).unwrap()));
        Ok(super::incident_candidates(known, &contract.id()?, request))
    }
    async fn fleet_candidates(
        &self,
        contract: &Contract,
        request: &crate::analytical::evidence::FleetResourceQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        self.fleet_queries.fetch_add(1, Ordering::SeqCst);
        request.validate(contract)?;
        let contract_id = contract.id()?;
        let publications =
            self.publications.values().map(|row| (row, self.catalog.publication().logical_values(row).unwrap()));
        let of_the_contract = publications.filter(|(_, values)| values["ContractId"].as_str() == Some(&contract_id));
        let mut page = super::fleet_candidates(of_the_contract, request);
        if let Some(hint) = &self.fleet_lookahead
            && !page.rows.is_empty()
            && request.selection.after.is_none()
        {
            page.rows.push(hint.clone());
            page.response_bytes = serde_json::to_vec(&page.rows).unwrap().len();
        }
        Ok(page)
    }
}

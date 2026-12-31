use super::*;
use crate::capture_fixtures::Recovery;
use crate::evidence::EvidenceRecoveryProvider;
use async_trait::async_trait;
use culprit_auth::CredentialResolver;
use culprit_collector_host::object_store::{self, RecoveryPolicy};
use culprit_core::evidence::{CommittedRange, NativePublication, NativeRange, RangeManifest};
use culprit_evidence::analytical::catalog::PhysicalCatalog;
use culprit_evidence::analytical::publication::{self, PublicationDomain, PublicationRow, PublicationSource};
use culprit_evidence::analytical::read_store::AnalyticalReadPage;
use culprit_evidence::analytical::read_store::AnalyticalReadStore;
use culprit_evidence::analytical::test_support::JsonProjection;
use culprit_evidence::analytical::{ProjectionCatalog, RowProjection, schema::ProjectedRow};
use culprit_evidence::delivery::heads::DiagnosticCompletion;
use culprit_evidence::delivery::mutations::{RecoveryWrite as _, commit_staged};
use culprit_evidence::delivery::object_store::transport::ObjectReadTransport;
use culprit_evidence::delivery::object_store::transport::*;
use culprit_evidence::delivery::originals::OriginalHistoryPointer;
use culprit_evidence::delivery::recovery::PayloadObject;
use culprit_evidence::delivery::recovery::RangeProof;
use culprit_evidence::delivery::recovery::RecoveryRead as _;
use culprit_evidence::delivery::recovery::reopen;
use culprit_model::error::Result;
use culprit_native_collector::collector::analytical::encoding::BatchEncoder;
use culprit_native_collector::collector::delivery::object_store::{NativeRecovery, ObjectRecoveryStore};
use culprit_native_collector::collector::delivery::recovery::RecoveryStore;
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::PublishedResourcePosition;
use culprit_protocol::TelemetryStream;
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, VecDeque},
    pin::Pin,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, ReadBuf},
    sync::Notify,
};

#[derive(Default)]
pub(in crate::evidence::tests) struct Objects {
    entries: Mutex<BTreeMap<String, (Vec<u8>, String)>>,
    revision: AtomicUsize,
    readonly: AtomicBool,
    pub(in crate::evidence::tests) reads: Mutex<Vec<String>>,
    pub(in crate::evidence::tests) stall: AtomicBool,
    pub(in crate::evidence::tests) allow_payloads: AtomicBool,
    pub(in crate::evidence::tests) stall_payload_body: AtomicBool,
    pub(in crate::evidence::tests) payload_started: Arc<Notify>,
    pub(in crate::evidence::tests) active: Arc<AtomicUsize>,
}
impl Objects {
    pub(in crate::evidence::tests) fn snapshot(&self) -> BTreeMap<String, (Vec<u8>, String)> {
        self.entries.lock().unwrap().clone()
    }
    /// Rewrites one object as a collector that did more would have written it. Returns its new size.
    pub(in crate::evidence::tests) fn rewrite(&self, key: &str, change: impl FnOnce(&mut serde_json::Value)) -> u64 {
        let mut entries = self.entries.lock().unwrap();
        let (bytes, _) = entries.get_mut(key).unwrap();
        let mut value = serde_json::from_slice(bytes).unwrap();
        change(&mut value);
        *bytes = serde_json::to_vec(&value).unwrap();
        bytes.len() as u64
    }
    pub(in crate::evidence::tests) fn remove_proofs(&self) {
        self.entries.lock().unwrap().retain(|key, _| !key.starts_with("validation/"));
    }
    pub(in crate::evidence::tests) fn remove_history(&self) {
        self.entries.lock().unwrap().clear();
    }
    pub(in crate::evidence::tests) fn remove_range_index(&self, range: &str) {
        assert!(self.entries.lock().unwrap().remove(&format!("ranges/{range}.json")).is_some());
    }
    pub(in crate::evidence::tests) fn corrupt_manifest(&self) {
        let mut entries = self.entries.lock().unwrap();
        let (_, (bytes, _)) = entries.iter_mut().find(|(key, _)| key.starts_with("manifests/")).unwrap();
        bytes.push(b' ');
    }
    pub(in crate::evidence::tests) fn corrupt_manifest_of(&self, range: &CommittedRange) {
        let key = format!("manifests/{}.json", range.manifest_digest());
        self.entries.lock().unwrap().get_mut(&key).unwrap().0.push(b' ');
    }
    /// Damages the original rows of one table, so that nothing can replace them in the archive.
    pub(in crate::evidence::tests) fn corrupt_originals_of(&self, range: &CommittedRange, stream: TelemetryStream) {
        let batch = range.manifest().batches.iter().find(|batch| batch.stream == stream).unwrap();
        let mut entries = self.entries.lock().unwrap();
        entries.get_mut(&batch.object).unwrap().0[0] ^= 1;
    }
}
struct PendingRead<'a>(&'a AtomicUsize);
impl Drop for PendingRead<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
struct StalledPayload {
    active: Arc<AtomicUsize>,
    started: Arc<Notify>,
    reading: bool,
}
impl AsyncRead for StalledPayload {
    fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if !self.reading {
            self.reading = true;
            self.active.fetch_add(1, Ordering::SeqCst);
            self.started.notify_one();
        }
        Poll::Pending
    }
}
impl Drop for StalledPayload {
    fn drop(&mut self) {
        if self.reading {
            self.active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}
#[async_trait]
impl ObjectTransport for Objects {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        assert!(!self.readonly.load(Ordering::SeqCst), "archive investigation attempted to mutate recovery history");
        let mut entries = self.entries.lock().unwrap();
        let matches = match condition {
            WriteCondition::Absent => !entries.contains_key(key),
            WriteCondition::Matches(expected) => entries.get(key).is_some_and(|(_, etag)| etag == expected),
        };
        if !matches {
            return Ok(ObjectWrite::ConditionNotMet);
        }
        let etag = self.revision.fetch_add(1, Ordering::SeqCst).to_string();
        entries.insert(key.into(), (bytes, etag.clone()));
        Ok(ObjectWrite::Written(Some(etag)))
    }
    async fn put_file(&self, key: &str, upload: FileUpload) -> Result<ObjectWrite> {
        let bytes = upload.bytes();
        let mut content = Vec::new();
        std::io::Read::read_to_end(&mut upload.into_reader()?, &mut content).unwrap();
        assert_eq!(content.len() as u64, bytes);
        self.put(key, content, WriteCondition::Absent).await
    }
}
#[async_trait]
impl culprit_evidence::delivery::object_store::transport::ObjectReadTransport for Objects {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        self.reads.lock().unwrap().push(key.into());
        if self.readonly.load(Ordering::SeqCst) {
            assert!(
                !is_payload_key(key) || self.allow_payloads.load(Ordering::SeqCst),
                "investigation must not reread raw native payloads without opt-in"
            );
        }
        if self.stall.load(Ordering::SeqCst) {
            self.active.fetch_add(1, Ordering::SeqCst);
            let _pending = PendingRead(&self.active);
            std::future::pending::<()>().await;
        }
        Ok(self.entries.lock().unwrap().get(key).map(|(bytes, etag)| ObjectRead {
            etag: etag.clone(),
            bytes: bytes.len() as u64,
            body: if is_payload_key(key) && self.stall_payload_body.load(Ordering::SeqCst) {
                Box::pin(StalledPayload {
                    active: self.active.clone(),
                    started: self.payload_started.clone(),
                    reading: false,
                })
            } else {
                Box::pin(std::io::Cursor::new(bytes.clone()))
            },
        }))
    }
}

pub(in crate::evidence::tests) struct Store {
    catalog: Arc<PhysicalCatalog<JsonProjection>>,
    rows: Mutex<BTreeMap<String, Vec<Vec<Value>>>>,
    additional_publications: Mutex<BTreeMap<String, Option<Vec<Value>>>>,
    candidate_pages: Mutex<VecDeque<Vec<Vec<Value>>>>,
    pub(in crate::evidence::tests) candidate_requests:
        Mutex<Vec<culprit_evidence::analytical::evidence::IncidentDiscoveryRequest>>,
    pub(in crate::evidence::tests) publication: Mutex<Option<Vec<Value>>>,
    pub(in crate::evidence::tests) requests: AtomicUsize,
    pub(in crate::evidence::tests) row_requests: Mutex<Vec<(TelemetryStream, usize, usize)>>,
    pub(in crate::evidence::tests) denied: AtomicBool,
}
#[async_trait]
impl AnalyticalReadStore for Store {
    fn destination(&self) -> &str {
        "fixture:archive"
    }
    fn catalog(&self) -> Arc<dyn ProjectionCatalog> {
        self.catalog.clone()
    }
    fn logical_values(&self, stream: TelemetryStream, row: &[Value]) -> Result<Map<String, Value>> {
        self.catalog.get(stream)?.logical_values(row)
    }
    async fn incident_candidates(
        &self,
        contract: &culprit_evidence::delivery::contract::Contract,
        request: &culprit_evidence::analytical::evidence::IncidentDiscoveryRequest,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        if let culprit_evidence::analytical::evidence::IncidentCandidateSelection::Open { .. } = request.selection {
            request.validate()?;
            let schema = self.catalog.get(TelemetryStream::DerivedIncidents)?;
            let saved = self.rows.lock().unwrap();
            let known = saved.values().flatten().filter(|row| row.len() == schema.columns().len());
            let known = known.map(|row| (row, schema.logical_values(row).unwrap()));
            return Ok(culprit_evidence::analytical::test_support::incident_candidates(
                known,
                &contract.id()?,
                request,
            ));
        }
        self.candidate_requests.lock().unwrap().push(request.clone());
        let rows = self.candidate_pages.lock().unwrap().pop_front().expect("unexpected discovery query");
        Ok(AnalyticalReadPage { response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows })
    }
    async fn resource_candidates(
        &self,
        contract: &culprit_evidence::delivery::contract::Contract,
        request: &culprit_evidence::analytical::evidence::PublishedResourceQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        use culprit_evidence::analytical::evidence::{PublishedResourceClock, PublishedResourceContent};
        self.requests.fetch_add(1, Ordering::SeqCst);
        request.validate(contract)?;
        let mut rows =
            self.additional_publications.lock().unwrap().values().filter_map(Clone::clone).collect::<Vec<_>>();
        rows.extend(self.publication.lock().unwrap().iter().cloned());
        let schema = self.catalog.publication();
        let values = |row: &Vec<Value>| schema.logical_values(row).unwrap();
        let position = |row: &Vec<Value>| {
            let fields = values(row);
            PublishedResourcePosition {
                resource_id: fields["ResourceId"].as_str().unwrap().into(),
                source_id: fields["SourceId"].as_str().unwrap().into(),
                range_id: fields["RangeId"].as_str().unwrap().into(),
            }
        };
        // A real store also leaves out the warnings that a newer analysis no longer found.
        let findings = self.catalog.get(TelemetryStream::DerivedFindings)?;
        let column = |name: &str| findings.columns().iter().position(|column| column.name == name).unwrap();
        let (outlook, range) = (column("Outlook"), column("RangeId"));
        let saved = self.rows.lock().unwrap();
        let found = saved.values().flatten().filter(|row| row.len() == findings.columns().len());
        let warned: Vec<_> = found.filter(|row| !row[outlook].is_null()).map(|row| row[range].clone()).collect();
        rows.retain(|row| {
            let fields = values(row);
            if request.content == PublishedResourceContent::EarlyWarnings && !warned.contains(&fields["RangeId"]) {
                return false;
            }
            let mut acquisition = request.selection.clone();
            if request.clock == PublishedResourceClock::NativeWindowCandidates {
                acquisition.window = None;
            }
            let selected = request.content.accepts_publication(&fields)
                && fields["RecoveryStoreId"].as_str() == Some(request.recovery_store_id.as_str())
                && match &request.database {
                    Some(database) => fields["DatabaseSelector"].as_str() == Some(database.key()),
                    None => fields["ResourceKind"].as_str() == Some("database"),
                }
                && acquisition.accepts_acquisition(
                    fields["CollectedFrom"].as_str().unwrap(),
                    fields["CollectedUntil"].as_str().unwrap(),
                )
                && request.selection.after.as_ref().is_none_or(|cursor| position(row) > cursor.position);
            if !selected || request.clock != PublishedResourceClock::NativeWindowCandidates {
                return selected;
            }
            match (fields["IntervalFrom"].as_str(), fields["IntervalUntil"].as_str()) {
                (Some(from), Some(until)) => {
                    // Both native adapters deliberately retain rounded boundary candidates; the service rechecks them.
                    let at = |value: &str| chrono::DateTime::parse_from_rfc3339(value).unwrap();
                    let window = request.selection.window.as_ref().unwrap();
                    at(from) <= at(&window.until) && at(until) >= at(&window.from)
                }
                _ => true,
            }
        });
        rows.sort_by_key(position);
        rows.truncate(request.selection.page_rows as usize + 1);
        Ok(AnalyticalReadPage { response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows })
    }
    async fn window_analyses(
        &self,
        contract: &culprit_evidence::delivery::contract::Contract,
        request: &culprit_evidence::analytical::evidence::PublishedResourceQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        request.validate(contract)?;
        let published = self.published_for(request);
        let saved = self.rows.lock().unwrap();
        let rows = |batch: &str, stream: TelemetryStream| {
            let schema = self.catalog.get(stream).unwrap();
            saved.get(batch).into_iter().flatten().map(|row| schema.logical_values(row).unwrap()).collect()
        };
        Ok(culprit_evidence::analytical::test_support::window_analyses(&published, rows, request))
    }
    async fn fleet_candidates(
        &self,
        contract: &culprit_evidence::delivery::contract::Contract,
        request: &culprit_evidence::analytical::evidence::FleetResourceQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        request.validate(contract)?;
        let published = self.published();
        let published = published.iter().map(|(row, values)| (row, values.clone()));
        Ok(culprit_evidence::analytical::test_support::fleet_candidates(published, request))
    }
    async fn window_arrival(
        &self,
        contract: &culprit_evidence::delivery::contract::Contract,
        request: &culprit_evidence::analytical::evidence::PublishedResourceQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        request.validate(contract)?;
        Ok(culprit_evidence::analytical::test_support::window_arrival(&self.published_for(request), request))
    }
    async fn window_parts(
        &self,
        contract: &culprit_evidence::delivery::contract::Contract,
        request: &culprit_evidence::analytical::evidence::WindowPartsQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        request.validate(contract)?;
        let published = self.published_for(&request.window);
        Ok(culprit_evidence::analytical::test_support::window_parts(&published, request))
    }
    async fn audit_membership(&self, _: &dyn RangeProof, _: usize) -> Result<usize> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        Ok(3)
    }
    async fn rows(
        &self,
        range: &dyn RangeProof,
        batch: &str,
        after: usize,
        until: usize,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        let stream = range.batches().iter().find(|candidate| candidate.batch_id == batch).unwrap().stream;
        self.row_requests.lock().unwrap().push((stream, after, until));
        let column = self.catalog.get(stream)?.columns().iter().position(|column| column.name == "RowOrdinal").unwrap();
        let rows = self.rows.lock().unwrap()[batch]
            .iter()
            .filter(|row| row[column].as_u64().is_some_and(|ordinal| ordinal > after as u64 && ordinal <= until as u64))
            .cloned()
            .collect::<Vec<_>>();
        Ok(AnalyticalReadPage { response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows })
    }
    async fn publication_rows(&self, range: &dyn RangeProof, _: usize) -> Result<AnalyticalReadPage> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        if self.denied.load(Ordering::SeqCst) {
            return Err(culprit_model::error::Error::new(
                culprit_model::error::ErrorCode::PermissionDenied,
                "owned fixture denied",
            ));
        }
        let rows = self
            .additional_publications
            .lock()
            .unwrap()
            .get(range.range_id())
            .cloned()
            .unwrap_or_else(|| self.publication.lock().unwrap().clone())
            .into_iter()
            .collect::<Vec<_>>();
        Ok(AnalyticalReadPage { response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows })
    }
}
impl Store {
    fn published(&self) -> Vec<(Vec<Value>, Map<String, Value>)> {
        let mut rows: Vec<_> = self.additional_publications.lock().unwrap().values().filter_map(Clone::clone).collect();
        rows.extend(self.publication.lock().unwrap().iter().cloned());
        let schema = self.catalog.publication();
        rows.into_iter().map(|row| (row.clone(), schema.logical_values(&row).unwrap())).collect()
    }
    /// The publications of the database that a question about a window names, and of its servers.
    fn published_for(
        &self,
        request: &culprit_evidence::analytical::evidence::PublishedResourceQuery,
    ) -> Vec<Map<String, Value>> {
        let mut published: Vec<_> = self.published().into_iter().map(|(_, values)| values).collect();
        published.retain(|values| {
            values["RecoveryStoreId"].as_str() == Some(request.recovery_store_id.as_str())
                && request.selectors().any(|own| values["DatabaseSelector"].as_str() == Some(own.key()))
        });
        published
    }
    pub(in crate::evidence::tests) fn replace_publication(&self, field: &str, value: Value) {
        let schema = self.catalog.publication();
        let index = schema.columns().iter().position(|column| column.name == field).unwrap();
        self.publication.lock().unwrap().as_mut().unwrap()[index] = value;
    }
    pub(in crate::evidence::tests) fn omit_first_row(&self) {
        self.rows.lock().unwrap().values_mut().next().unwrap().remove(0);
    }
    pub(in crate::evidence::tests) fn corrupt_row(&self) {
        let schema = self.catalog.get(TelemetryStream::OperationalSamples).unwrap();
        let column = schema.columns().iter().position(|column| column.name == "FactKind").unwrap();
        self.rows.lock().unwrap().values_mut().next().unwrap()[0][column] = serde_json::json!("unproven-fact");
    }
}
struct Archive(Arc<Objects>);
impl EvidenceRecoveryProvider for Archive {
    fn name(&self) -> &str {
        "fixture-recovery"
    }
    fn configure(
        &self,
        _: &Value,
        profile: &str,
        credentials: &dyn CredentialResolver,
    ) -> Result<Arc<dyn ObjectReadTransport>> {
        credentials.bearer(profile)?;
        Ok(self.0.clone())
    }
}
struct Warehouse(Arc<Store>);
impl EvidenceStoreProvider for Warehouse {
    fn name(&self) -> &str {
        "fixture-warehouse"
    }
    fn configure(
        &self,
        _: &Value,
        profile: &str,
        credentials: &dyn CredentialResolver,
    ) -> Result<Arc<dyn AnalyticalReadStore>> {
        credentials.bearer(profile)?;
        Ok(self.0.clone())
    }
}

pub(in crate::evidence::tests) struct Fixture {
    pub(in crate::evidence::tests) objects: Arc<Objects>,
    pub(in crate::evidence::tests) store: Arc<Store>,
    pub(in crate::evidence::tests) service: EvidenceService,
    pub(in crate::evidence::tests) request: EvidenceRequest,
    pub(in crate::evidence::tests) config: EvidenceConfig,
    pub(in crate::evidence::tests) runtime: EvidenceRuntime,
    pub(in crate::evidence::tests) profiles: Arc<super::super::profiles::Profiles>,
    /// Authenticated conservative row-planning bound, separate from bytes actually returned by the transport.
    pub(in crate::evidence::tests) largest_row_response_bytes: u32,
}
impl Fixture {
    pub(in crate::evidence::tests) async fn new() -> Self {
        let (source, records) = crate::capture_fixtures::observations::memory_failure_evidence();
        Self::capture(source, records).await
    }
    pub(in crate::evidence::tests) async fn capture(
        source: CollectionDescription,
        records: Vec<TelemetryRecord>,
    ) -> Self {
        Self::capture_with_read_metrics(source, records, 0, None).await
    }
    pub(in crate::evidence::tests) async fn capture_with_read_metrics(
        source: CollectionDescription,
        records: Vec<TelemetryRecord>,
        source_queries: u32,
        read_metrics: Option<ReadWorkMetrics>,
    ) -> Self {
        Self::first(source, records, |manifest| {
            manifest.source_queries = source_queries;
            manifest.read_metrics = read_metrics;
        })
        .await
    }
    /// The same, collected at this time.
    pub(in crate::evidence::tests) async fn capture_collected(
        source: CollectionDescription,
        records: Vec<TelemetryRecord>,
        [from, until]: [&str; 2],
    ) -> Self {
        let collected = |manifest: &mut RangeManifest| {
            (manifest.collected_from, manifest.collected_until) = (from.into(), until.into());
        };
        Self::first(source, records, collected).await
    }
    /// An archive with one capture.
    async fn first(
        source: CollectionDescription,
        records: Vec<TelemetryRecord>,
        describe: impl FnOnce(&mut RangeManifest),
    ) -> Self {
        let objects = Arc::new(Objects::default());
        let catalog = Arc::new(PhysicalCatalog::<JsonProjection>::new().unwrap());
        let mut native = Recovery::capture("fixture:archive", catalog.digest(), source, records, 100_000);
        describe(&mut native.manifest);
        let archive = Arc::new(
            ObjectRecoveryStore::create(NativeRecovery::fixture(), objects.clone(), native.manifest.contract.clone())
                .await
                .unwrap(),
        );
        let material =
            archive_capture(objects.clone(), catalog.clone(), archive, native, Arc::new(NativePublication)).await;
        let manifest = material.range.manifest().clone();
        let largest_row_response_bytes = material.largest_row_response_bytes;
        let store = Arc::new(Store {
            catalog,
            rows: Mutex::new(material.rows),
            publication: Mutex::new(Some(material.publication)),
            additional_publications: Mutex::new(BTreeMap::new()),
            candidate_pages: Mutex::new(VecDeque::new()),
            candidate_requests: Mutex::new(vec![]),
            requests: AtomicUsize::new(0),
            row_requests: Mutex::new(Vec::new()),
            denied: AtomicBool::new(false),
        });
        let profiles = Arc::new(super::super::profiles::Profiles::default());
        let runtime = EvidenceRuntime::empty(
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
            crate::evidence::BuiltinWarehouseReplay::default(),
        )
        .with_credentials(profiles.clone())
        .with_recovery_provider(Arc::new(Archive(objects.clone())))
        .unwrap()
        .with_evidence_store_provider(Arc::new(Warehouse(store.clone())))
        .unwrap();
        let config = EvidenceConfig {
            pipeline: "pipeline".into(),
            shard: "shard-0".into(),
            credentials: BTreeMap::new(),
            recovery: crate::recovery_config::RecoveryConfig {
                provider: "fixture-recovery".into(),
                options: crate::recovery_config::RecoveryOptions::new(),
                credential: "archive-reader".into(),
            },
            warehouse: EvidenceStoreConfig {
                provider: "fixture-warehouse".into(),
                options: serde_json::json!({}),
                credential: "warehouse-reader".into(),
            },
        };
        let service = runtime.evidence(&config).unwrap();
        let request = EvidenceRequest {
            range_id: manifest.range_id,
            families: vec![EvidenceFamily::OperationalSamples],
            budget: EvidenceReadBudget { page_rows: 1, ..Default::default() },
        };
        objects.readonly.store(true, Ordering::SeqCst);
        objects.reads.lock().unwrap().clear();
        Self { objects, store, service, request, config, runtime, profiles, largest_row_response_bytes }
    }
    /// The same genuine stage/commit/encode owner adds a distinct immutable capture to this test archive.
    pub(in crate::evidence::tests) async fn append_capture(
        &self,
        source: CollectionDescription,
        rows: Vec<TelemetryRecord>,
        sequence: u64,
    ) -> CommittedRange {
        let native = Recovery::try_capture("fixture:archive", self.store.catalog.digest(), source, rows, sequence)
            .unwrap_or_else(|error| panic!("archive capture {sequence}: {error:?}"));
        self.append(native).await
    }
    /// The same, collected at this time.
    pub(in crate::evidence::tests) async fn append_collected(
        &self,
        source: CollectionDescription,
        rows: Vec<TelemetryRecord>,
        sequence: u64,
        [from, until]: [&str; 2],
    ) -> CommittedRange {
        let mut native = Recovery::capture("fixture:archive", self.store.catalog.digest(), source, rows, sequence);
        (native.manifest.collected_from, native.manifest.collected_until) = (from.into(), until.into());
        self.append(native).await
    }
    pub(in crate::evidence::tests) async fn append_read(
        &self,
        source: CollectionDescription,
        rows: Vec<TelemetryRecord>,
        capture: culprit_model::CaptureIdentity,
    ) -> CommittedRange {
        let schema = self.store.catalog.digest();
        self.append(Recovery::capture_as("fixture:archive", schema, source, rows, capture)).await
    }
    /// The same, by a collector whose table shows `shown` in the place of the original that it keeps.
    pub(in crate::evidence::tests) async fn append_contradicting(
        &self,
        source: CollectionDescription,
        rows: Vec<TelemetryRecord>,
        sequence: u64,
        shown: TelemetryRecord,
    ) -> CommittedRange {
        let native = Recovery::capture("fixture:archive", self.store.catalog.digest(), source, rows, sequence);
        self.append_written_by(UncheckedArchive, native, Arc::new(Contradicting(shown))).await
    }
    /// A diagnosis whose references lead to captures that aren't there. The collector's archive would refuse it.
    pub(in crate::evidence::tests) async fn append_unchecked(
        &self,
        source: CollectionDescription,
        rows: Vec<TelemetryRecord>,
        sequence: u64,
    ) -> CommittedRange {
        let native = Recovery::capture("fixture:archive", self.store.catalog.digest(), source, rows, sequence);
        self.append_written_by(UncheckedArchive, native, Arc::new(NativePublication)).await
    }
    async fn append(&self, native: Recovery) -> CommittedRange {
        self.append_written_by(NativeRecovery::fixture(), native, Arc::new(NativePublication)).await
    }
    async fn append_written_by<P: RecoveryPolicy<Domain = NativeRange>>(
        &self,
        policy: P,
        native: Recovery,
        writer: Arc<Writer>,
    ) -> CommittedRange {
        self.objects.readonly.store(false, Ordering::SeqCst);
        let contract = native.manifest.contract.clone();
        let archive =
            Arc::new(object_store::ObjectRecoveryStore::open(policy, self.objects.clone(), contract).await.unwrap());
        let material = archive_capture(self.objects.clone(), self.store.catalog.clone(), archive, native, writer).await;
        let range = material.range;
        let mut existing = self.store.rows.lock().unwrap();
        for (batch, rows) in material.rows {
            assert!(existing.insert(batch, rows).is_none());
        }
        self.store
            .additional_publications
            .lock()
            .unwrap()
            .insert(range.manifest().range_id.clone(), Some(material.publication));
        self.objects.readonly.store(true, Ordering::SeqCst);
        range
    }
    /// As it is once every capture is published and has its diagnosis. The archive's root lists those that still wait,
    /// and an answer reads the root.
    pub(in crate::evidence::tests) fn settle(&self) {
        use culprit_evidence::delivery::{object_store::state::ROOT_KEY, pending::PendingRanges};
        self.objects.rewrite(ROOT_KEY, |root| {
            root["pending"] = serde_json::to_value(PendingRanges::default()).unwrap();
        });
    }
    pub(in crate::evidence::tests) fn rows_for(
        &self,
        range: &CommittedRange,
        stream: TelemetryStream,
    ) -> Vec<Vec<Value>> {
        let batch = range.manifest().batches.iter().find(|batch| batch.stream == stream).unwrap();
        self.store.rows.lock().unwrap()[&batch.batch_id].clone()
    }
    pub(in crate::evidence::tests) fn unpublish(&self, range: &CommittedRange) {
        self.store.additional_publications.lock().unwrap().insert(range.manifest().range_id.clone(), None);
    }
    pub(in crate::evidence::tests) fn omit_row(
        &self,
        range: &CommittedRange,
        stream: TelemetryStream,
        position: usize,
    ) {
        let batch = range.manifest().batches.iter().find(|batch| batch.stream == stream).unwrap();
        self.store.rows.lock().unwrap().get_mut(&batch.batch_id).unwrap().remove(position);
    }
    /// What the archive has in this column of the first row of a capture.
    pub(in crate::evidence::tests) fn first_cell(
        &self,
        range: &CommittedRange,
        stream: TelemetryStream,
        column: &str,
    ) -> Value {
        let columns = self.store.catalog.get(stream).unwrap().columns();
        let column = columns.iter().position(|known| known.name == column).unwrap();
        self.rows_for(range, stream)[0][column].clone()
    }
    /// Changes what the table holds in one row, as a fault of the store or a wrong write would.
    pub(in crate::evidence::tests) fn corrupt_row(
        &self,
        range: &CommittedRange,
        stream: TelemetryStream,
        position: usize,
        column: &str,
    ) {
        let columns = self.store.catalog.get(stream).unwrap().columns();
        let column = columns.iter().position(|known| known.name == column).unwrap();
        let batch = range.manifest().batches.iter().find(|batch| batch.stream == stream).unwrap();
        let mut rows = self.store.rows.lock().unwrap();
        rows.get_mut(&batch.batch_id).unwrap()[position][column] = serde_json::json!("damaged");
    }
    pub(in crate::evidence::tests) fn restore_rows(
        &self,
        range: &CommittedRange,
        stream: TelemetryStream,
        rows: Vec<Vec<Value>>,
    ) {
        let batch = range.manifest().batches.iter().find(|batch| batch.stream == stream).unwrap();
        self.store.rows.lock().unwrap().insert(batch.batch_id.clone(), rows);
    }
    pub(in crate::evidence::tests) fn candidate_pages(&self, pages: Vec<Vec<Vec<Value>>>) {
        self.store.candidate_pages.lock().unwrap().extend(pages);
    }
}
type Writer = dyn PublicationDomain<CollectionDescription, ExportedRecord>;
struct Contradicting(TelemetryRecord);
impl PublicationDomain<CollectionDescription, ExportedRecord> for Contradicting {
    fn observation(&self, source: PublicationSource<'_, CollectionDescription>) -> Result<Value> {
        NativePublication.observation(source)
    }
    fn prepare_row(
        &self,
        input: &mut ProjectedRow,
        row: PublicationRow<'_, CollectionDescription, ExportedRecord>,
    ) -> Result<()> {
        let shown = ExportedRecord { record: self.0.clone(), ..row.row().clone() };
        NativePublication.prepare_row(input, PublicationRow::new(row.source(), &shown))
    }
}
/// Not the collector's archive: it takes a diagnosis without looking up what it refers to. So a test with it proves what
/// a reader does with an incident, and nothing about whether a collector could have written it.
struct UncheckedArchive;
#[async_trait]
impl RecoveryPolicy for UncheckedArchive {
    type Domain = NativeRange;
    fn eligible(manifest: &RangeManifest) -> Result<bool> {
        NativeRecovery::eligible(manifest)
    }
    fn settled_parent(manifest: &RangeManifest) -> Option<&DiagnosticCaptureRef> {
        NativeRecovery::settled_parent(manifest)
    }
    fn completion(manifest: &RangeManifest) -> Option<DiagnosticCompletion<'_>> {
        NativeRecovery::completion(manifest)
    }
    fn validate_pending_input(manifest: &RangeManifest, input: &DiagnosticCaptureRef, controller: u32) -> Result<()> {
        NativeRecovery::validate_pending_input(manifest, input, controller)
    }
    async fn validate_staged(
        &self,
        _: &dyn RecoveryStore<NativeRange>,
        _: &RangeManifest,
    ) -> Result<Vec<OriginalHistoryPointer>> {
        Ok(vec![])
    }
}
struct ArchiveMaterial {
    range: CommittedRange,
    rows: BTreeMap<String, Vec<Vec<Value>>>,
    publication: Vec<Value>,
    largest_row_response_bytes: u32,
}
async fn archive_capture<P: RecoveryPolicy<Domain = NativeRange>>(
    objects: Arc<Objects>,
    catalog: Arc<PhysicalCatalog<JsonProjection>>,
    archive: Arc<object_store::ObjectRecoveryStore<P>>,
    native: Recovery,
    writer: Arc<Writer>,
) -> ArchiveMaterial {
    let manifest = native.manifest.clone();
    let fence = archive.acquire().await.unwrap();
    let expected = archive.checkpoint_head().await.unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let mut staged = Vec::new();
    for batch in &manifest.batches {
        let payload = PayloadObject::from(batch);
        let mut input = native.open_object(&payload).await.unwrap();
        let mut bytes = Vec::new();
        input.read_to_end(&mut bytes).await.unwrap();
        let path = scratch.path().join(&batch.batch_id);
        std::fs::write(&path, &bytes).unwrap();
        staged.push(archive.stage(&payload, &path).await.unwrap());
    }
    commit_staged(&*archive, &fence, expected.as_deref(), Arc::new(manifest.clone()), &staged).await.unwrap();
    let range = reopen(archive.as_ref(), &manifest.range_id).await.unwrap();
    let indexes = culprit_evidence::analytical::indexes::ProjectionIndexWriter::new(objects);
    let encoder = BatchEncoder::new(catalog.clone(), archive, scratch.path(), writer).unwrap();
    let mut rows = BTreeMap::new();
    let mut largest_row_response_bytes = 0;
    for batch in manifest.batches.iter().filter(|batch| batch.delivery_required) {
        let encoded = encoder.encode(&range, &batch.batch_id).await.unwrap();
        largest_row_response_bytes =
            largest_row_response_bytes.max(encoded.digests.iter().map(|row| row.response_bytes).max().unwrap_or(0));
        indexes.put(&encoded.index_key, &encoded.digests).await.unwrap();
        rows.insert(
            batch.batch_id.clone(),
            std::fs::read_to_string(encoded.path())
                .unwrap()
                .lines()
                .map(|line| physical_row(catalog.get(batch.stream).unwrap(), line.as_bytes()))
                .collect(),
        );
    }
    let schema = catalog.publication();
    let values = schema.project(&publication::input(catalog.as_ref(), &range).unwrap()).unwrap();
    let publication = physical_row(schema, &schema.encode(&values).unwrap());
    ArchiveMaterial { range, rows, publication, largest_row_response_bytes }
}

fn physical_row(schema: &JsonProjection, bytes: &[u8]) -> Vec<Value> {
    let values: Map<String, Value> = serde_json::from_slice(bytes).unwrap();
    schema.columns().iter().map(|column| values[&column.name].clone()).collect()
}

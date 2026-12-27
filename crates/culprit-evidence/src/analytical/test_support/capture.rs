//! A portable synthetic capture for the physical adapters' conformance tests.
use crate::{
    analytical::{
        ProjectionCatalog,
        evidence::{ArchivedCopy, DefinitionRequest, EvidenceDomain},
        publication::{CaptureContext, PublicationContent, PublicationRow},
        schema::{ProjectedRow, capture::DefinitionInventory, samples::Resource},
    },
    delivery::{
        contract::Contract,
        evidence::{BatchManifest, RowReceipt, range_id_for},
        range::{RangeDomain, RangeManifest},
        recovery::{PayloadObject, RecoveryRead, RecoveryReader},
    },
};
use async_trait::async_trait;
use culprit_model::time::{SourceContinuity, canonical_time};
use culprit_model::{
    CaptureIdentity, CaptureRevision, Engine, EngineId, Result, error_detail::DeliveryProblem, plan::digest,
};
use culprit_protocol::{
    CaptureExport, CapturedRange, DecodedProjection, DefinitionContentKind, EXPORT_FORMAT_VERSION, ExportedRecord,
    NativeRecordIdentity, REPRESENTATION_VERSION, ReferenceCoverage, RetainedRecord, StreamAdvance, TelemetryRange,
    TelemetryStream, batch_id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::io::Cursor;

const START: &str = "2024-01-01T10:00:00Z";
const END: &str = "2024-01-01T10:00:01Z";
const STREAM: TelemetryStream = TelemetryStream::ResourceSamples;

#[derive(Clone, Debug, PartialEq)]
pub struct FixtureDomain;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct FixtureSource {
    pub owner: EngineId,
    pub scope_id: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct FixtureRow {
    stream: TelemetryStream,
    data: FixtureSample,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
struct FixtureSample {
    at: String,
    data_io_accounting: String,
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

impl CaptureExport for FixtureRow {
    type Source = FixtureSource;

    fn export(source: &FixtureSource, capture: &CaptureIdentity, record: Self) -> Result<ExportedRecord<Self>> {
        record.validate_retained(source)?;
        Ok(ExportedRecord {
            format_version: EXPORT_FORMAT_VERSION,
            representation_version: REPRESENTATION_VERSION,
            capture: capture.clone(),
            batch_id: batch_id(&capture.observation_id, STREAM)?,
            record_id: Some(digest(&serde_json::to_vec(&(&source.scope_id, &record)).map_err(|_| invalid())?).into()),
            record,
        })
    }

    fn export_in(
        source: &FixtureSource,
        capture: &CaptureIdentity,
        record: Self,
        owner: Engine,
    ) -> Result<ExportedRecord<Self>> {
        if owner.id() != source.owner {
            return Err(invalid());
        }
        Self::export(source, capture, record)
    }
}

impl RetainedRecord for FixtureRow {
    fn receipt_scope_id(source: &FixtureSource) -> Result<String> {
        Ok(source.scope_id.clone())
    }
    fn declared_population(_: &FixtureSource) -> Option<culprit_protocol::captured_snapshot::CapturedStreamRows> {
        None
    }
    fn source_owner(source: &FixtureSource) -> EngineId {
        source.owner.clone()
    }
    fn stream(&self) -> TelemetryStream {
        self.stream
    }
    fn native_identity(&self) -> NativeRecordIdentity {
        NativeRecordIdentity::ResourceSample { at: self.data.at.clone(), replica_id: None }
    }
    fn is_valid(&self) -> bool {
        // Every sample lies in the second that ends the capture.
        let at = self.data.at.strip_prefix(END.trim_end_matches('Z'));
        self.stream == STREAM
            && at.is_some_and(|rest| rest == "Z" || rest.starts_with('.'))
            && culprit_model::parse_utc_instant(&self.data.at).is_ok()
            && self.data.data_io_accounting == "unknown"
    }
    fn measurement_references_resolved(&self) -> Option<bool> {
        None
    }
    fn validate_retained(&self, source: &FixtureSource) -> Result<()> {
        (self.is_valid() && FixtureDomain::source_is_complete(source)).then_some(()).ok_or_else(invalid)
    }
}

impl RangeDomain for FixtureDomain {
    type Source = FixtureSource;
    type Investigation = ();
    type ReadMetrics = ();

    fn streams(_: &FixtureSource) -> &[TelemetryStream] {
        &[STREAM]
    }
    fn source_is_complete(source: &FixtureSource) -> bool {
        culprit_model::valid_digest(&source.scope_id)
    }
    fn target(_: &FixtureSource) -> Option<&culprit_protocol::CollectionTarget> {
        None
    }
    fn logical_source_id(source: &FixtureSource) -> Result<String> {
        Ok(Self::captured_range(source)?.scope_id)
    }
    fn captured_range(source: &FixtureSource) -> Result<CapturedRange> {
        Self::source_is_complete(source)
            .then(|| CapturedRange { scope_id: source.scope_id.clone(), range: TelemetryRange::Current })
            .ok_or_else(invalid)
    }
    fn validate_investigation(_: &FixtureSource, _: &()) -> Result<()> {
        Err(invalid())
    }
    fn read_work_is_settled(_: &()) -> bool {
        false
    }
    fn file_feed_advance(_: &FixtureSource) -> Result<Option<StreamAdvance>> {
        Ok(None)
    }
}

impl EvidenceDomain for FixtureDomain {
    type Row = FixtureRow;
    type DefinitionBinding = ();
    /// The public copy contains just the sample time, regardless of timestamp precision in the store.
    type PublicCopy = String;
    type MetricsSummary = ();

    fn definition_requests(_: &FixtureSource, _: &FixtureRow) -> Result<Vec<DefinitionRequest<()>>> {
        Ok(vec![])
    }
    fn definition_matches(_: &(), _: DefinitionContentKind, _: &FixtureSource, _: &FixtureRow) -> Result<bool> {
        Ok(false)
    }

    fn capture_context(manifest: &RangeManifest<Self>, manifest_digest: &str) -> Result<CaptureContext> {
        Ok(CaptureContext {
            contract_id: json!(manifest.contract.id()?),
            manifest_sha256: json!(manifest_digest),
            schema_digest: json!(manifest.contract.schema_digest()),
            range_id: json!(manifest.range_id),
            range_kind: json!("current"),
            resource_id: json!(manifest.source.scope_id),
            resource_kind: json!("database"),
            database_selector: Value::Null,
            source_id: json!(manifest.source.scope_id),
            logical_source_id: json!(manifest.source.scope_id),
            source_name: json!("fixture"),
            engine: json!(manifest.source.owner),
            continuity: json!("unverified"),
            references_complete: json!(true),
            collected_from: json!(manifest.collected_from),
            collected_until: json!(manifest.collected_until),
            optional: Default::default(),
        })
    }

    fn prepare_row(
        input: &mut ProjectedRow,
        row: PublicationRow<'_, FixtureSource, ExportedRecord<FixtureRow>>,
    ) -> Result<()> {
        DefinitionInventory { definition_payloads: json!([]) }.append_to(input)?;
        let sample = &row.row().record.data;
        Resource {
            sample_at: json!(sample.at),
            data_io_accounting: json!(sample.data_io_accounting),
            metrics: json!([]),
            replica_id: Value::Null,
            replica_role: Value::Null,
            native_sample: Value::Null,
        }
        .append_to(input)
    }

    fn publication_content(manifest: &RangeManifest<Self>) -> Result<PublicationContent<'_, ()>> {
        let _ = Self::captured_range(&manifest.source)?;
        Ok(PublicationContent {
            source: "fixture",
            continuity: &SourceContinuity::Unverified,
            observation: json!({"kind": "snapshot", "data": {"observed_from": START, "observed_until": END}}),
            read_metrics: None,
        })
    }

    fn decode(
        source: &FixtureSource,
        stream: TelemetryStream,
        fields: &Map<String, Value>,
    ) -> Result<DecodedProjection<FixtureRow>> {
        let at = fields.get("SampleAt").and_then(Value::as_str).ok_or_else(invalid)?.into();
        let data_io_accounting = fields.get("DataIoAccounting").and_then(Value::as_str).ok_or_else(invalid)?.into();
        let row = FixtureRow { stream, data: FixtureSample { at, data_io_accounting } };
        row.validate_retained(source)?;
        Ok(DecodedProjection::Record(Box::new(row)))
    }

    fn archived_copy(
        _: &FixtureSource,
        _: TelemetryStream,
        fields: &Map<String, Value>,
    ) -> Result<ArchivedCopy<String>> {
        let at = fields.get("SampleAt").and_then(Value::as_str).ok_or_else(invalid)?;
        Ok(ArchivedCopy::Whole(canonical_time(at)?))
    }
    fn public_copy(row: &FixtureRow) -> Result<Option<String>> {
        Ok(Some(canonical_time(&row.data.at)?))
    }
}

pub struct FixtureRecovery {
    pub manifest: RangeManifest<FixtureDomain>,
    pub row: ExportedRecord<FixtureRow>,
    store_id: String,
    bytes: Vec<u8>,
}
impl FixtureRecovery {
    pub fn new(destination: &str, catalog: &dyn ProjectionCatalog) -> Result<Self> {
        Self::with_sequence(destination, catalog, 1)
    }

    pub fn with_sequence(destination: &str, catalog: &dyn ProjectionCatalog, sequence: u32) -> Result<Self> {
        Self::with_rows(destination, catalog, sequence, 1)
    }

    pub fn with_rows(destination: &str, catalog: &dyn ProjectionCatalog, sequence: u32, rows: u32) -> Result<Self> {
        let contract = Contract::new("fixture".into(), "fixture".into(), destination.into(), catalog.digest().into())?;
        let source =
            FixtureSource { owner: EngineId::from_static("fixture-owner"), scope_id: digest(b"fixture source") };
        let capture = CaptureIdentity {
            observation_id: if sequence == 1 { "fixture".into() } else { format!("fixture-{sequence}") },
            revision: Some(CaptureRevision {
                outbox_id: "fixture".into(),
                sequence: sequence.to_string(),
                owner_epoch: "1".into(),
            }),
        };
        let row = |index: u32| {
            let at = if index == 0 { END.into() } else { END.replace('Z', &format!(".{index:06}Z")) };
            let data = FixtureSample { at, data_io_accounting: "unknown".into() };
            FixtureRow::export(&source, &capture, FixtureRow { stream: STREAM, data })
        };
        let mut bytes = Vec::new();
        let mut receipts = Vec::new();
        for index in 0..rows {
            let row = row(index)?;
            serde_json::to_writer(&mut bytes, &row).map_err(|_| invalid())?;
            bytes.push(b'\n');
            receipts.push(RowReceipt::from_export(&row, index + 1)?);
        }
        let row = row(0)?;
        let sha256 = digest(&bytes);
        let batch = BatchManifest {
            batch_id: row.batch_id.clone(),
            stream: STREAM,
            object: format!("payloads/{sha256}.ndjson"),
            sha256,
            bytes: bytes.len() as u64,
            rows: receipts,
            delivery_required: true,
        };
        let manifest = RangeManifest {
            range_id: range_id_for(&contract, &capture)?,
            capture_manifest_sha256: digest(b"original"),
            contract,
            capture,
            source,
            investigation: None,
            reference_coverage: ReferenceCoverage { complete: true, integrity_complete: true, ..Default::default() },
            collected_from: START.into(),
            collected_until: END.into(),
            source_queries: 1,
            read_metrics: None,
            batches: vec![batch],
            advances: vec![],
            partial: None,
        };
        manifest.validate()?;
        Ok(Self { manifest, row, store_id: digest(b"fixture-store"), bytes })
    }
}

#[async_trait]
impl RecoveryRead<FixtureDomain> for FixtureRecovery {
    fn id(&self) -> &str {
        &self.store_id
    }
    async fn load(&self, range_id: &str) -> Result<RangeManifest<FixtureDomain>> {
        (range_id == self.manifest.range_id).then(|| self.manifest.clone()).ok_or_else(invalid)
    }
    async fn capture_manifest(&self, capture: &CaptureIdentity) -> Result<RangeManifest<FixtureDomain>> {
        (capture == &self.manifest.capture).then(|| self.manifest.clone()).ok_or_else(invalid)
    }
    async fn open_object(&self, batch: &PayloadObject) -> Result<RecoveryReader> {
        if batch != &PayloadObject::from(&self.manifest.batches[0]) {
            return Err(invalid());
        }
        Ok(Box::pin(Cursor::new(self.bytes.clone())))
    }
}

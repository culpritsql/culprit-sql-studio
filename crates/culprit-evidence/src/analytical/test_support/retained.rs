//! Manufacture a sealed range through the same export, domain and recovery contracts as a real source.
//! A consumer supplies the roster and its native reference accounting. No engine details live here.
use crate::analytical::evidence::EvidenceDomain;
use crate::delivery::contract::Contract;
use crate::delivery::evidence::{BatchManifest, RowReceipt, range_id_for};
use crate::delivery::range::{RangeDomain, RangeManifest};
use crate::delivery::recovery::{PayloadObject, RecoveryRead, RecoveryReader};
use async_trait::async_trait;
use culprit_model::Result;
use culprit_model::{CaptureIdentity, CaptureRevision, Engine, EngineId, error_detail::DeliveryProblem, plan::digest};
use culprit_protocol::{CollectionStop, ExportedRecord, ReferenceCoverage, RetainedRecord, batch_id};
use std::{
    collections::BTreeMap,
    pin::Pin,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, ReadBuf};

#[derive(Clone, Copy)]
pub enum Fault {
    None,
    Corrupt,
    Truncate,
    LateError,
    Stall,
}
struct Input {
    bytes: Vec<u8>,
    offset: usize,
    fault: Fault,
}
impl AsyncRead for Input {
    fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.offset == self.bytes.len() {
            match self.fault {
                Fault::LateError => {
                    return Poll::Ready(Err(std::io::Error::other("owned late failure")));
                }
                Fault::Stall => return Poll::Pending,
                _ => (),
            }
        }
        let count = buffer.remaining().min(self.bytes.len() - self.offset);
        buffer.put_slice(&self.bytes[self.offset..self.offset + count]);
        self.offset += count;
        Poll::Ready(Ok(()))
    }
}
// Match the immutable object reader's digest-shaped namespace; every fixture proof uses this one identity.
const RECOVERY_NAMESPACE_ID: &str = "115b0ffaac2f6cedf03639eddc53fcd7bca966e4bfb23da4b4005722e83353e1";

/// Historical rejection fixtures must name the exact rule that refused the original.
#[derive(Clone, Copy, Debug)]
pub enum OriginalRefusal {
    ForeignOwner,
    /// A sibling from a different owner also fails the native source check after normalization.
    ForeignUnscopedSample,
    /// The capture claims one engine and names a dataset of another.
    ForeignDataset,
    UnscopedSample,
    MssqlDataset,
    /// The row names a source that its read doesn't have. So it isn't valid on its own either.
    ForeignSource,
    CachedSample,
}

impl OriginalRefusal {
    /// The writer and the reader compare the owners before they ask the rule of a row.
    pub fn check(self, refusal: &culprit_model::Error) {
        let owner = matches!(self, Self::ForeignOwner | Self::ForeignUnscopedSample | Self::ForeignDataset);
        self.named(refusal, if owner { Some("telemetry.export.owner_matches_capture") } else { self.row_rule() });
    }

    /// The same for a check that doesn't compare the owners.
    pub fn check_row(self, refusal: &culprit_model::Error) {
        self.named(refusal, self.row_rule());
    }

    /// `None` if the row fits its capture, and only the owner is wrong.
    pub fn row_rule(self) -> Option<&'static str> {
        Some(match self {
            Self::ForeignOwner => return None,
            Self::ForeignDataset => "telemetry.export.operational_dataset_engine_matches",
            Self::ForeignUnscopedSample | Self::UnscopedSample => "telemetry.export.unscoped_operational_row_matches",
            Self::MssqlDataset | Self::ForeignSource => "telemetry.export.mssql_operational_row_matches_dataset",
            Self::CachedSample => "telemetry.export.cached_sample_matches",
        })
    }

    fn named(self, refusal: &culprit_model::Error, rule: Option<&str>) {
        assert!(rule.is_some(), "{self:?} has no rule for a row");
        assert_eq!(
            refusal.diagnostic().and_then(|diagnostic| diagnostic.locator_in_test()),
            rule,
            "an unrelated refusal cannot be used to manufacture a historical original",
        );
    }
}

pub trait FixtureBinding: Send + Sync + 'static {
    type Domain: EvidenceDomain;
    fn owner(id: &EngineId) -> Engine;
    /// Recreate the historical wire form only in a fixture that a current admitted writer refused.
    fn historical_record(
        source: &Source<Self>,
        capture: &CaptureIdentity,
        record: Row<Self>,
        expected: OriginalRefusal,
    ) -> Result<ExportedRecord<Row<Self>>>;
    fn references(source: &Source<Self>, records: &[Row<Self>]) -> ReferenceCoverage;
}

pub type Source<F> = <<F as FixtureBinding>::Domain as RangeDomain>::Source;
pub type Row<F> = <<F as FixtureBinding>::Domain as EvidenceDomain>::Row;

fn numbered(sequence: u64) -> CaptureIdentity {
    CaptureIdentity {
        observation_id: format!("native-observation-{sequence}"),
        revision: Some(CaptureRevision {
            outbox_id: "outbox".into(),
            owner_epoch: "1".into(),
            sequence: sequence.to_string(),
        }),
    }
}

pub struct Recovery<F: FixtureBinding> {
    pub manifest: RangeManifest<F::Domain>,
    pub(super) objects: BTreeMap<String, Vec<u8>>,
    pub fault: Mutex<Fault>,
    pub object_reads: AtomicUsize,
}
impl<F: FixtureBinding> Recovery<F> {
    pub fn from_objects(manifest: RangeManifest<F::Domain>, objects: BTreeMap<String, Vec<u8>>) -> Self {
        manifest.validate().unwrap();
        Self { manifest, objects, fault: Mutex::new(Fault::None), object_reads: AtomicUsize::new(0) }
    }
    pub fn clear_batches(&mut self) {
        self.objects.clear();
        let scope = F::Domain::captured_range(&self.manifest.source).unwrap().scope_id;
        for batch in &mut self.manifest.batches {
            batch.bytes = 0;
            batch.sha256 = digest(b"");
            batch.object = PayloadObject::batch_key(batch.stream, &scope, &batch.sha256);
            batch.rows.clear();
            self.objects.insert(batch.object.clone(), vec![]);
        }
    }
    pub fn capture(destination: &str, schema: &str, source: Source<F>, records: Vec<Row<F>>, sequence: u64) -> Self {
        Self::try_capture(destination, schema, source, records, sequence).unwrap()
    }
    pub fn try_capture(
        destination: &str,
        schema: &str,
        source: Source<F>,
        records: Vec<Row<F>>,
        sequence: u64,
    ) -> Result<Self> {
        let owner = F::owner(&Row::<F>::source_owner(&source));
        Self::try_capture_in(destination, schema, source, records, sequence, owner)
    }

    /// A read with a position of its own, for tests in which several reads of one interval compete.
    pub fn capture_as(
        destination: &str,
        schema: &str,
        source: Source<F>,
        records: Vec<Row<F>>,
        capture: CaptureIdentity,
    ) -> Self {
        let owner = F::owner(&Row::<F>::source_owner(&source));
        Self::admit(destination, schema, source, records, capture, owner).unwrap()
    }

    pub fn try_capture_in(
        destination: &str,
        schema: &str,
        source: Source<F>,
        records: Vec<Row<F>>,
        sequence: u64,
        owner: culprit_model::Engine,
    ) -> Result<Self> {
        Self::admit(destination, schema, source, records, numbered(sequence), owner)
    }

    fn admit(
        destination: &str,
        schema: &str,
        source: Source<F>,
        records: Vec<Row<F>>,
        capture: CaptureIdentity,
        owner: culprit_model::Engine,
    ) -> Result<Self> {
        let streams = F::Domain::streams(&source);
        if records.iter().any(|record| !streams.contains(&record.stream())) {
            return Err(culprit_model::locate_error!(
                CollectionStop::InvalidPage.error(),
                "telemetry.fixture.stream_matches_capture"
            ));
        }
        culprit_protocol::require_capture_owner(&source, &owner.id())?;
        Self::seal_capture(destination, schema, source, records, capture, |source, capture, record| {
            ExportedRecord::new_in(source, capture, record, owner)
        })
    }

    /// Only a capture refused by the admitted writer may exercise the historical reader path.
    pub fn capture_for_refusal(
        expected: OriginalRefusal,
        destination: &str,
        schema: &str,
        source: Source<F>,
        records: Vec<Row<F>>,
        sequence: u64,
    ) -> Self {
        let refusal = Self::try_capture(destination, schema, source.clone(), records.clone(), sequence)
            .err()
            .expect("the historical fixture must fail admitted export");
        expected.check(&refusal);
        Self::seal_capture(destination, schema, source, records, numbered(sequence), |source, capture, record| {
            F::historical_record(source, capture, record, expected)
        })
        .unwrap()
    }

    fn seal_capture(
        destination: &str,
        schema: &str,
        source: Source<F>,
        records: Vec<Row<F>>,
        capture: CaptureIdentity,
        export: impl Fn(&Source<F>, &CaptureIdentity, Row<F>) -> Result<ExportedRecord<Row<F>>>,
    ) -> Result<Self> {
        let contract = Contract::new("pipeline".into(), "shard-0".into(), destination.into(), schema.into())?;
        let advances = F::Domain::file_feed_advance(&source)?.into_iter().collect();
        // Real manifest bytes are exercised by the collector's sealed-manifest fixtures.
        let mut manifest = RangeManifest::<F::Domain> {
            capture_manifest_sha256: digest(b"fixture-manifest"),
            investigation: None,
            partial: None,
            range_id: range_id_for(&contract, &capture)?,
            contract,
            capture,
            reference_coverage: F::references(&source, &records),
            source,
            collected_from: "2020-01-01T12:00:00Z".into(),
            collected_until: "2020-01-01T12:00:01Z".into(),
            source_queries: 0,
            read_metrics: None,
            batches: Vec::new(),
            advances,
        };
        let scope = F::Domain::captured_range(&manifest.source)?.scope_id;
        let streams = F::Domain::streams(&manifest.source);
        let mut objects = BTreeMap::new();
        manifest.batches = streams
            .iter()
            .map(|stream| -> Result<BatchManifest> {
                let mut bytes = Vec::new();
                let mut rows = Vec::new();
                for record in records.iter().filter(|record| record.stream() == *stream) {
                    let exported = export(&manifest.source, &manifest.capture, record.clone())?;
                    rows.push(RowReceipt::from_export(&exported, u32::try_from(rows.len() + 1).unwrap())?);
                    serde_json::to_writer(&mut bytes, &exported).map_err(|_| DeliveryProblem::Integrity.error())?;
                    bytes.push(b'\n');
                }
                let sha256 = digest(&bytes);
                let object = PayloadObject::batch_key(*stream, &scope, &sha256);
                let batch = BatchManifest {
                    batch_id: batch_id(&manifest.capture.observation_id, *stream).unwrap(),
                    stream: *stream,
                    object: object.clone(),
                    sha256,
                    bytes: bytes.len() as u64,
                    rows,
                    delivery_required: stream.delivery_required(),
                };
                objects.insert(object, bytes);
                Ok(batch)
            })
            .collect::<Result<Vec<_>>>()?;
        manifest.validate()?;
        Ok(Self { manifest, objects, fault: Mutex::new(Fault::None), object_reads: AtomicUsize::new(0) })
    }
}
#[async_trait]
impl<F: FixtureBinding> RecoveryRead<F::Domain> for Recovery<F> {
    fn id(&self) -> &str {
        RECOVERY_NAMESPACE_ID
    }
    async fn capture_manifest(&self, capture: &CaptureIdentity) -> Result<RangeManifest<F::Domain>> {
        if &self.manifest.capture != capture {
            return Err(DeliveryProblem::NotReady.error());
        }
        Ok(self.manifest.clone())
    }
    async fn load(&self, id: &str) -> Result<RangeManifest<F::Domain>> {
        assert_eq!(id, self.manifest.range_id);
        Ok(self.manifest.clone())
    }
    async fn open_object(&self, batch: &PayloadObject) -> Result<RecoveryReader> {
        self.object_reads.fetch_add(1, Ordering::SeqCst);
        let fault = *self.fault.lock().unwrap();
        let mut bytes = self.objects.get(&batch.object).unwrap().clone();
        match fault {
            Fault::Corrupt => {
                *bytes.last_mut().unwrap() = b' ';
            }
            Fault::Truncate => {
                bytes.truncate(bytes.len() - 4);
            }
            _ => (),
        }
        Ok(Box::pin(Input { bytes, offset: 0, fault }))
    }
}

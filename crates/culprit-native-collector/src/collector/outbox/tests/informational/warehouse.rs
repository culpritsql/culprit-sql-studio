//! In-memory native transport only. Production encoding, indexes, receipts and publication own every proof.

use super::*;
use crate::collector::analytical::sink::AnalyticalStore;
use crate::collector::delivery::sink::{Publication, Submission};
use culprit_core::evidence::{CommittedRange, NativeRange};
use culprit_evidence::analytical::ProjectionCatalog;
use culprit_evidence::analytical::RowProjection;
use culprit_evidence::analytical::read_store::AnalyticalReadPage;
use culprit_evidence::analytical::read_store::AnalyticalReadStore;
use culprit_evidence::analytical::write_store::{BatchUpload, TableColumns, declared_columns};
use culprit_evidence::delivery::recovery::RangeProof;
use culprit_model::{ErrorDetail, error_detail::DeliveryProblem};
use culprit_protocol::TelemetryStream;
use serde_json::{Map, Value};
use std::{collections::BTreeMap, sync::Mutex};

pub(super) struct Warehouse {
    catalog: Arc<PhysicalCatalog<JsonProjection>>,
    rows: Mutex<BTreeMap<String, Vec<Vec<Value>>>>,
    publications: Mutex<Vec<Vec<Value>>>,
}
impl Warehouse {
    pub fn new(catalog: Arc<PhysicalCatalog<JsonProjection>>) -> Self {
        Self { catalog, rows: Mutex::new(BTreeMap::new()), publications: Mutex::new(Vec::new()) }
    }
    pub fn omit(&self, batch: &str, index: usize) {
        drop(self.rows.lock().unwrap().get_mut(batch).unwrap().remove(index));
    }
    pub async fn assert_publication_visibility(
        &self,
        sink: &dyn TelemetrySink<NativeRange>,
        reader: &EvidenceReader,
        publication: &Publication,
        range: &CommittedRange,
    ) {
        let [row]: [_; 1] = std::mem::take(&mut *self.publications.lock().unwrap()).try_into().unwrap();
        assert!(!sink.publication_visible(publication, range).await.unwrap());
        let missing = reader.read_metadata(range, EvidenceReadBudget::default()).await.unwrap();
        assert_eq!(missing.gaps()[0].reason, EvidenceGapReason::NotPublished);

        let mut conflict = row.clone();
        conflict[0] = Value::String("different-publication".into());
        let integrity = Some(ErrorDetail::Delivery(DeliveryProblem::Integrity));
        for rows in [vec![row.clone(), row.clone()], vec![row.clone(), conflict.clone()], vec![conflict]] {
            *self.publications.lock().unwrap() = rows;
            assert_eq!(sink.publication_visible(publication, range).await.unwrap_err().detail, integrity);
            // The writer stops. A reader is told of it, and takes what the capture says of itself from the manifest.
            let replay = reader.read_metadata(range, EvidenceReadBudget::default()).await.unwrap();
            let [gap] = replay.gaps() else { panic!("one gap: {:?}", replay.gaps()) };
            assert_eq!((gap.reason, &gap.batch_id), (EvidenceGapReason::Damaged, &None));
            assert_eq!(replay.source(), &range.manifest().source);
        }

        *self.publications.lock().unwrap() = vec![row];
        assert!(sink.publication_visible(publication, range).await.unwrap());
        assert!(reader.read_metadata(range, EvidenceReadBudget::default()).await.unwrap().is_read_complete());
    }
    fn page(rows: Vec<Vec<Value>>, limit: usize) -> Result<AnalyticalReadPage> {
        let response_bytes = serde_json::to_vec(&rows).unwrap().len();
        if response_bytes > limit {
            return Err(DeliveryProblem::Capacity.error());
        }
        Ok(AnalyticalReadPage { rows, response_bytes })
    }
}
#[async_trait::async_trait]
impl AnalyticalReadStore for Warehouse {
    fn destination(&self) -> &str {
        "fixture:informational"
    }
    fn catalog(&self) -> Arc<dyn ProjectionCatalog> {
        self.catalog.clone()
    }
    fn logical_values(&self, stream: TelemetryStream, row: &[Value]) -> Result<Map<String, Value>> {
        self.catalog.get(stream)?.logical_values(row)
    }
    async fn audit_membership(&self, _: &dyn RangeProof, _: usize) -> Result<usize> {
        Ok(1)
    }
    async fn rows(
        &self,
        range: &dyn RangeProof,
        batch_id: &str,
        after: usize,
        until: usize,
        limit: usize,
    ) -> Result<AnalyticalReadPage> {
        let batch = range.batches().iter().find(|batch| batch.batch_id == batch_id).unwrap();
        let schema = self.catalog.get(batch.stream)?;
        let ordinal = schema.columns().iter().position(|column| column.name == "RowOrdinal").unwrap();
        let rows = self.rows.lock().unwrap();
        let selected = rows
            .get(batch_id)
            .into_iter()
            .flatten()
            .filter(|row| row[ordinal].as_u64().is_some_and(|n| n > after as u64 && n <= until as u64))
            .cloned()
            .collect();
        Self::page(selected, limit)
    }
    async fn publication_rows(&self, _: &dyn RangeProof, limit: usize) -> Result<AnalyticalReadPage> {
        Self::page(self.publications.lock().unwrap().clone(), limit)
    }
}
#[async_trait::async_trait]
impl AnalyticalStore for Warehouse {
    async fn dispatch(
        &self,
        range: &dyn RangeProof,
        _: &DeliveryAttempt,
        encoded: Arc<dyn BatchUpload>,
    ) -> Result<Submission> {
        let batch = range.batches().iter().find(|batch| batch.batch_id == encoded.batch_id()).unwrap();
        let schema = self.catalog.get(batch.stream)?;
        let rows = std::fs::read_to_string(encoded.path())
            .unwrap()
            .lines()
            .map(|line| {
                let fields: Map<String, Value> = serde_json::from_str(line).unwrap();
                schema.columns().iter().map(|column| fields[&column.name].clone()).collect()
            })
            .collect();
        self.rows.lock().unwrap().insert(batch.batch_id.clone(), rows);
        Ok(Submission::Accepted)
    }
    async fn publish(&self, _: &dyn RangeProof, _: &DeliveryAttempt, _: &str, bytes: Vec<u8>) -> Result<()> {
        let fields: Map<String, Value> = serde_json::from_slice(&bytes).unwrap();
        *self.publications.lock().unwrap() =
            vec![self.catalog.publication().columns().iter().map(|column| fields[&column.name].clone()).collect()];
        Ok(())
    }
    async fn table_columns(&self) -> Result<TableColumns> {
        Ok(declared_columns(self.catalog.as_ref()))
    }
}

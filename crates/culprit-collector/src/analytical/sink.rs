//! Shared warehouse delivery: dispatch never proves visibility, and retirement requires exact readback plus publication.
use super::{
    encoding::{BatchEncoder, EncodedBatch},
    publication::ControlPublisher,
};
use crate::delivery::sink::*;
use async_trait::async_trait;
use culprit_evidence::analytical::{
    catalog::CatalogBinding, indexes::ProjectionIndexWriter, read_store::AnalyticalReadStore, receipts::ReceiptReader,
};
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::receipts::ReceiptPage;
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_evidence::delivery::recovery::RecoveryRead;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use std::{path::Path, sync::Arc};

/// Native warehouse operations. Implementations own wire/query details; no lifecycle or receipt policy is delegated.
#[async_trait]
pub trait AnalyticalStore: AnalyticalReadStore {
    fn polling_mode(&self) -> &'static str;
    async fn dispatch(
        &self,
        range: &CommittedRange,
        attempt: &DeliveryAttempt,
        batch: Arc<EncodedBatch>,
    ) -> Result<Submission>;
    async fn publish(&self, range: &CommittedRange, attempt: &DeliveryAttempt, id: &str, bytes: Vec<u8>) -> Result<()>;
}

pub struct AnalyticalSink {
    contract: Contract,
    recovery_id: String,
    store: Arc<dyn AnalyticalStore>,
    encoder: BatchEncoder,
    indexes: Arc<ProjectionIndexWriter>,
    receipts: ReceiptReader,
    control: ControlPublisher,
}
impl AnalyticalSink {
    pub fn new(
        contract: Contract,
        recovery: Arc<dyn RecoveryRead>,
        indexes: Arc<ProjectionIndexWriter>,
        store: Arc<dyn AnalyticalStore>,
        scratch: &Path,
    ) -> Result<Self> {
        Self::new_in(contract, recovery, indexes, store, scratch, &std::convert::identity)
    }

    pub fn new_in(
        contract: Contract,
        recovery: Arc<dyn RecoveryRead>,
        indexes: Arc<ProjectionIndexWriter>,
        store: Arc<dyn AnalyticalStore>,
        scratch: &Path,
        bind_catalog: &CatalogBinding<'_>,
    ) -> Result<Self> {
        contract.validate()?;
        let catalog = bind_catalog(store.catalog());
        if contract.destination() != store.destination() {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        if contract.schema_digest() != catalog.digest() {
            return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()));
        }
        let recovery_id = recovery.id().to_owned();
        Ok(Self {
            contract,
            recovery_id,
            encoder: BatchEncoder::new(catalog.clone(), recovery, scratch)?,
            receipts: ReceiptReader::new(store.clone(), catalog.clone(), indexes.reader()),
            control: ControlPublisher::new(catalog, store.clone()),
            store,
            indexes,
        })
    }
    fn validate_range(&self, range: &CommittedRange) -> Result<()> {
        if range.manifest().contract != self.contract || range.store_id() != self.recovery_id {
            return Err(locate_error!(
                DeliveryProblem::DestinationChanged.error(),
                "delivery.analytical_sink.range.contract_and_store_match"
            ));
        }
        Ok(())
    }
}
#[async_trait]
impl TelemetrySink for AnalyticalSink {
    async fn validate_contract(&self, contract: &Contract) -> Result<()> {
        if contract != &self.contract {
            return Err(locate_error!(
                DeliveryProblem::DestinationChanged.error(),
                "delivery.analytical_sink.contract.matches"
            ));
        }
        Ok(())
    }
    async fn dispatch(&self, range: &CommittedRange, attempt: &DeliveryAttempt, batch_id: &str) -> Result<Submission> {
        self.validate_range(range)?;
        attempt.validate()?;
        let batch = Arc::new(self.encoder.encode(range, batch_id).await?);
        self.indexes.put(&batch.index_key, &batch.digests).await?;
        self.store.dispatch(range, attempt, batch).await
    }
    async fn receipts(&self, range: &CommittedRange, cursor: Option<&str>, page_rows: u32) -> Result<ReceiptPage> {
        self.validate_range(range)?;
        self.receipts.receipts(range, cursor, page_rows).await
    }
    async fn publish(&self, range: &VerifiedRange, attempt: &DeliveryAttempt) -> Result<Publication> {
        self.validate_range(range.committed())?;
        attempt.validate()?;
        self.control.publish(range, attempt).await
    }
    async fn publication_visible(&self, publication: &Publication, range: &CommittedRange) -> Result<bool> {
        self.validate_range(range)?;
        self.control.visible(publication, range).await
    }
    async fn poll_updates(&self, cursor: Option<&str>, limit: u32) -> Result<DeliveryUpdates> {
        if limit == 0 || limit > 128 {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        let mode = self.store.polling_mode();
        Ok(DeliveryUpdates {
            updates: vec![],
            next_cursor: mode.into(),
            expired: cursor.is_some_and(|cursor| cursor != mode),
        })
    }
}

//! Shared warehouse delivery: dispatch never proves visibility, and retirement requires exact readback plus publication.
use super::{
    encoding::{BatchEncoder, BatchPublication},
    publication::{ControlPublisher, PublicationInput},
};
use crate::delivery::sink::*;
use async_trait::async_trait;
use culprit_evidence::analytical::evidence::EvidenceDomain;
use culprit_evidence::analytical::{indexes::ProjectionIndexWriter, receipts::ReceiptReader};
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::receipts::ReceiptPage;
use culprit_evidence::delivery::recovery::{CommittedRange, RecoveryRead};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use std::{path::Path, sync::Arc};

pub use culprit_evidence::analytical::write_store::AnalyticalStore;

pub struct AnalyticalSink<D: EvidenceDomain> {
    contract: Contract,
    recovery_id: String,
    store: Arc<dyn AnalyticalStore>,
    encoder: BatchEncoder<D>,
    indexes: Arc<ProjectionIndexWriter>,
    receipts: ReceiptReader,
    control: ControlPublisher<D>,
}
impl<D: EvidenceDomain> AnalyticalSink<D> {
    pub fn new(
        contract: Contract,
        recovery: Arc<dyn RecoveryRead<D>>,
        indexes: Arc<ProjectionIndexWriter>,
        store: Arc<dyn AnalyticalStore>,
        scratch: &Path,
        publication: Arc<BatchPublication<D>>,
        control_input: PublicationInput<D>,
    ) -> Result<Self> {
        contract.validate()?;
        let catalog = store.catalog();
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
            encoder: BatchEncoder::new(catalog.clone(), recovery, scratch, publication.clone())?,
            receipts: ReceiptReader::new(store.clone(), catalog.clone(), indexes.reader()),
            control: ControlPublisher::new(catalog, store.clone(), publication, control_input),
            store,
            indexes,
        })
    }
    fn validate_range(&self, range: &CommittedRange<D>) -> Result<()> {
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
impl<D: EvidenceDomain> TelemetrySink<D> for AnalyticalSink<D> {
    async fn validate_contract(&self, contract: &Contract) -> Result<()> {
        if contract != &self.contract {
            return Err(locate_error!(
                DeliveryProblem::DestinationChanged.error(),
                "delivery.analytical_sink.contract.matches"
            ));
        }
        Ok(())
    }
    async fn dispatch(
        &self,
        range: &CommittedRange<D>,
        attempt: &DeliveryAttempt,
        batch_id: &str,
    ) -> Result<Submission> {
        self.validate_range(range)?;
        attempt.validate()?;
        let batch = Arc::new(self.encoder.encode(range, batch_id).await?);
        self.indexes.put(&batch.index_key, &batch.digests).await?;
        self.store.dispatch(range, attempt, batch).await
    }
    async fn receipts(&self, range: &CommittedRange<D>, cursor: Option<&str>, page_rows: u32) -> Result<ReceiptPage> {
        self.validate_range(range)?;
        self.receipts.receipts(range, cursor, page_rows).await
    }
    async fn publish(&self, range: &VerifiedRange<D>, attempt: &DeliveryAttempt) -> Result<Publication> {
        self.validate_range(range.committed())?;
        attempt.validate()?;
        self.control.publish(range, attempt).await
    }
    async fn publication_visible(&self, publication: &Publication, range: &CommittedRange<D>) -> Result<bool> {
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

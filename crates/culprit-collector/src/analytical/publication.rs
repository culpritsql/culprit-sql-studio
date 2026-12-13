//! Deterministic completion and full content verification, including successful-empty captures.
use super::{encoding::BatchPublication, sink::AnalyticalStore};
use crate::delivery::sink::DeliveryAttempt;
use crate::delivery::sink::Publication;
use crate::delivery::sink::VerifiedRange;
use culprit_evidence::analytical::evidence::EvidenceDomain;
use culprit_evidence::analytical::schema::ProjectedRow;
use culprit_evidence::analytical::{ProjectionCatalog, projection, read_store::MAX_READ_RESPONSE_BYTES};
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use std::sync::Arc;
pub type PublicationInput<D> =
    fn(&dyn ProjectionCatalog, &CommittedRange<D>, &BatchPublication<D>) -> Result<ProjectedRow>;

pub struct ControlPublisher<D: EvidenceDomain> {
    catalog: Arc<dyn ProjectionCatalog>,
    store: Arc<dyn AnalyticalStore>,
    publication: Arc<BatchPublication<D>>,
    input: PublicationInput<D>,
}
impl<D: EvidenceDomain> ControlPublisher<D> {
    pub fn new(
        catalog: Arc<dyn ProjectionCatalog>,
        store: Arc<dyn AnalyticalStore>,
        publication: Arc<BatchPublication<D>>,
        input: PublicationInput<D>,
    ) -> Self {
        Self { catalog, store, publication, input }
    }
    pub async fn publish(&self, verified: &VerifiedRange<D>, attempt: &DeliveryAttempt) -> Result<Publication> {
        let range = verified.committed();
        self.validate(range)?;
        if verified.receipts_digest() != range.manifest().receipts_digest()? {
            return Err(locate_error!(invalid(), "delivery.control.publish.receipts_digest_matches"));
        }
        let input = self.input(range)?;
        let schema = self.catalog.publication();
        let values = schema.project(&input)?;
        let bytes = schema.encode(&values)?;
        let id = input["publication_id"]
            .as_str()
            .ok_or_else(|| locate_error!(invalid(), "delivery.control.publish.id_exists"))?;
        self.store.publish(range, attempt, id, bytes).await?;
        Ok(Publication { range_id: range.manifest().range_id.clone(), manifest_digest: range.manifest_digest().into() })
    }
    pub async fn visible(&self, publication: &Publication, range: &CommittedRange<D>) -> Result<bool> {
        self.validate(range)?;
        if publication.range_id != range.manifest().range_id || publication.manifest_digest != range.manifest_digest() {
            return Err(locate_error!(invalid(), "delivery.control.visibility.publication_matches_range"));
        }
        let schema = self.catalog.publication();
        let wanted = projection::digest(&schema.project(&self.input(range)?)?)?;
        let rows = self.store.publication_rows(range, MAX_READ_RESPONSE_BYTES).await?.rows;
        if rows.len() > 1 {
            return Err(locate_error!(invalid(), "delivery.control.visibility.unique_row"));
        }
        let Some(row) = rows.first() else {
            return Ok(false);
        };
        if schema.returned_digest(row)? != wanted {
            return Err(locate_error!(invalid(), "delivery.control.visibility.digest_matches"));
        }
        Ok(true)
    }
    fn validate(&self, range: &CommittedRange<D>) -> Result<()> {
        let contract = &range.manifest().contract;
        if contract.destination() != self.store.destination() {
            return Err(locate_error!(
                DeliveryProblem::DestinationChanged.error(),
                "delivery.control.publication.destination_matches"
            ));
        }
        if contract.schema_digest() != self.catalog.digest() {
            return Err(locate_error!(
                DeliveryProblem::UnsupportedSchema.error(),
                "delivery.control.publication.schema_matches"
            ));
        }
        Ok(())
    }
    pub fn input(&self, range: &CommittedRange<D>) -> Result<ProjectedRow> {
        (self.input)(self.catalog.as_ref(), range, self.publication.as_ref())
    }
}
/// The expected completion row is the same for publishing and read-only evidence validation.
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

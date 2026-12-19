//! Read existing committed captures without creating history, acquiring write ownership or opening a source database.
mod artifacts;
pub mod capture;
pub use culprit_evidence::reader_contract::archive::WindowArtifactChoice;
mod fleet;
mod incidents;
pub use incidents::{IncidentRequest, NamedWindowQuery};
mod query_helpers;
mod resources;
mod session;
use culprit_evidence::reader_contract::archive::ArchiveDomain;
pub use session::{EvidenceMetadataLookup, EvidenceReadPermit, EvidenceSession, ReadFence};

use culprit_evidence::analytical::evidence::EvidenceCapture;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::object_store::transport::ObjectReadTransport;
use culprit_model::{Error, Result, Roster, error_detail::DeliveryProblem, valid_digest};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

pub struct EvidenceRequest {
    pub range_id: String,
    pub families: Vec<EvidenceFamily>,
    pub budget: EvidenceReadBudget,
}
impl EvidenceRequest {
    pub fn validate(&self) -> Result<()> {
        self.budget.validate()?;
        if !valid_digest(&self.range_id) || !EvidenceFamily::valid_selection(&self.families) {
            return Err(invalid());
        }
        Ok(())
    }
}

pub struct EvidenceService<D: ArchiveDomain> {
    pipeline: Arc<D::Pipeline>,
    roster: Arc<Roster>,
    recovery: Arc<dyn ObjectReadTransport>,
    contract: Contract,
    reader: EvidenceReader,
}
/// Compose the concrete retained analysis with a reader selected by the host.
#[derive(Clone)]
pub struct ArchiveReplay<D: ArchiveDomain> {
    pipeline: Arc<D::Pipeline>,
}

impl<D: ArchiveDomain> Default for ArchiveReplay<D> {
    fn default() -> Self {
        Self { pipeline: Arc::new(D::pipeline()) }
    }
}

impl<D: ArchiveDomain> culprit_protocol::WarehouseReplay<EvidenceReader, Arc<dyn ObjectReadTransport>, Contract>
    for ArchiveReplay<D>
{
    type Service = EvidenceService<D>;

    fn bind(
        &self,
        roster: Arc<Roster>,
        reader: EvidenceReader,
        recovery: Arc<dyn ObjectReadTransport>,
        contract: Contract,
    ) -> EvidenceService<D> {
        EvidenceService { pipeline: self.pipeline.clone(), roster, recovery, contract, reader }
    }
}

impl<D: ArchiveDomain> EvidenceService<D> {
    /// Called only after taking exclusive ownership. A dropped future may still have native work in either adapter.
    pub fn can_retire(&mut self) -> bool {
        self.reader.native_reads_settled() && self.recovery.native_reads_settled()
    }

    pub fn roster(&self) -> &Roster {
        &self.roster
    }

    pub fn pipeline(&self) -> &D::Pipeline {
        &self.pipeline
    }

    pub fn contract(&self) -> &Contract {
        &self.contract
    }

    pub async fn read(
        &self,
        request: &EvidenceRequest,
        cancellation: &CancellationToken,
    ) -> Result<EvidenceCapture<D>> {
        request.validate()?;
        let capture = self.session(request.budget, cancellation)?.read(&request.range_id, &request.families).await?;
        culprit_evidence::original_projection::admit_captures_in([&capture], self.roster())?;
        Ok(capture)
    }

    /// Related captures share one allowance and deadline. Failure closes the session; retries require a new action.
    pub fn session<'a>(
        &'a self,
        budget: EvidenceReadBudget,
        cancellation: &'a CancellationToken,
    ) -> Result<EvidenceSession<'a, D>> {
        EvidenceSession::new(self, budget, cancellation)
    }
}

fn invalid() -> Error {
    DeliveryProblem::InvalidContract.error()
}

#[cfg(feature = "test-support")]
mod test_support;

fn target<D: ArchiveDomain>(source: &D::Source) -> Result<&culprit_protocol::CollectionTarget> {
    D::target(source).ok_or_else(|| DeliveryProblem::Integrity.error())
}

fn capacity() -> Error {
    DeliveryProblem::Capacity.error()
}

fn integrity() -> Error {
    DeliveryProblem::Integrity.error()
}

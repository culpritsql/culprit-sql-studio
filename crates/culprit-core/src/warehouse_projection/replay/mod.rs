//! Read existing committed captures without creating history, acquiring write ownership or opening a source database.
mod artifacts;
pub use artifacts::{WindowArtifactChoice, window_artifact_choices};
mod fleet;
pub(in crate::warehouse_projection) mod incidents;
pub use incidents::{IncidentRequest, NamedWindowQuery};
mod query_helpers;
mod resources;
mod session;
use crate::warehouse_projection::BuiltinWarehouseProjection;
pub use session::{EvidenceMetadataLookup, EvidenceReadPermit, EvidenceSession, ReadFence};

use crate::evidence::EvidenceCapture;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::object_store::transport::ObjectReadTransport;
use culprit_model::{Error, Result, Roster, error_detail::DeliveryProblem, valid_digest};
use culprit_read::cancellation::CollectionCancellation;
use std::sync::Arc;

pub use super::BuiltinWarehouseReplies;
pub use culprit_evidence::reader_contract::{
    FleetReadFailure, WarehouseFleetReader, WarehouseFleetTask, WarehouseIncidentReader,
};

pub type WarehouseIncidentTask<'a> =
    culprit_evidence::reader_contract::WarehouseIncidentTask<'a, crate::IncidentReadReport>;
pub type WarehouseResourcesTask<'a> =
    culprit_evidence::reader_contract::WarehouseResourcesTask<'a, crate::telemetry::TelemetryCollection>;
pub type WarehouseWindowTask<'a> =
    culprit_evidence::reader_contract::WarehouseWindowTask<'a, crate::WarehouseWindowReport>;
pub type WarehouseArtifactsTask<'a> = culprit_evidence::reader_contract::WarehouseArtifactsTask<'a, crate::Plan>;

pub struct EvidenceRequest {
    pub range_id: String,
    pub families: Vec<EvidenceFamily>,
    pub budget: EvidenceReadBudget,
}
impl EvidenceRequest {
    pub fn validate(&self) -> Result<()> {
        self.budget.validate()?;
        if !valid_digest(&self.range_id)
            || self.families.is_empty()
            || self.families.len() > EvidenceFamily::ALL.len()
            || self.families.iter().enumerate().any(|(index, family)| self.families[..index].contains(family))
        {
            return Err(invalid());
        }
        Ok(())
    }
}

pub struct EvidenceService {
    pipeline: Arc<culprit_core::analysis::Pipeline>,
    projection: Arc<BuiltinWarehouseProjection>,
    roster: Arc<Roster>,
    recovery: Arc<dyn ObjectReadTransport>,
    contract: Contract,
    reader: EvidenceReader,
}
/// Compose the concrete retained analysis with a reader selected by the host.
#[derive(Clone)]
pub struct BuiltinWarehouseReplay {
    pipeline: Arc<culprit_core::analysis::Pipeline>,
    projection: Arc<BuiltinWarehouseProjection>,
}

impl Default for BuiltinWarehouseReplay {
    fn default() -> Self {
        Self {
            pipeline: Arc::new(culprit_core::analysis::Pipeline::builtin()),
            projection: Arc::new(BuiltinWarehouseProjection),
        }
    }
}

impl culprit_protocol::WarehouseReplay<EvidenceReader, Arc<dyn ObjectReadTransport>, Contract>
    for BuiltinWarehouseReplay
{
    type Service = EvidenceService;

    fn bind(
        &self,
        roster: Arc<Roster>,
        reader: EvidenceReader,
        recovery: Arc<dyn ObjectReadTransport>,
        contract: Contract,
    ) -> EvidenceService {
        EvidenceService {
            pipeline: self.pipeline.clone(),
            projection: self.projection.clone(),
            roster,
            recovery,
            contract,
            reader,
        }
    }
}

impl EvidenceService {
    pub fn roster(&self) -> &Roster {
        &self.roster
    }

    pub fn pipeline(&self) -> &culprit_core::analysis::Pipeline {
        &self.pipeline
    }

    pub fn contract(&self) -> &Contract {
        &self.contract
    }

    pub async fn read(
        &self,
        request: &EvidenceRequest,
        cancellation: &CollectionCancellation,
    ) -> Result<EvidenceCapture> {
        request.validate()?;
        let capture = self.session(request.budget, cancellation)?.read(&request.range_id, &request.families).await?;
        crate::retained_synthesis::collected_resources::admit_captures_in([&capture], self.roster())?;
        Ok(capture)
    }

    /// Related captures share one allowance and deadline. Failure closes the session; retries require a new action.
    pub fn session<'a>(
        &'a self,
        budget: EvidenceReadBudget,
        cancellation: &'a CollectionCancellation,
    ) -> Result<EvidenceSession<'a>> {
        EvidenceSession::new(self, budget, cancellation)
    }
}

fn invalid() -> Error {
    DeliveryProblem::InvalidContract.error()
}

#[cfg(feature = "test-support")]
mod test_support;

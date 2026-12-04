//! Read existing committed captures without creating history, acquiring write ownership or opening a source database.
mod artifacts;
pub use artifacts::{WindowArtifactChoice, window_artifact_choices};
mod fleet;
mod incidents;
pub use incidents::{IncidentRequest, NamedWindowQuery};
mod query_helpers;
mod resources;
mod session;
use culprit_core::warehouse_projection::BuiltinWarehouseProjection;
pub use culprit_warehouse::evidence::{
    Analysis, EvidenceConfig, EvidenceRecoveryProvider, EvidenceStoreConfig, EvidenceStoreProvider, stores,
};
use culprit_warehouse::evidence::{EvidenceBackend, ReadOnlyStores};
pub use session::{EvidenceMetadataLookup, EvidenceReadPermit, EvidenceSession, ReadFence};

use culprit_evidence::analytical::evidence::EvidenceCapture;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::analytical::query_helpers::{QueryHelperAssets, QueryHelperBinding};
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::object_store::transport::ObjectReadTransport;
use culprit_model::{Error, Result, Roster, error_detail::DeliveryProblem, valid_digest};
use culprit_read::cancellation::CollectionCancellation;
use serde_json::Value;
use std::sync::Arc;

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
    pipeline: Arc<culprit_checks::Pipeline>,
    projection: Arc<BuiltinWarehouseProjection>,
    roster: Arc<Roster>,
    recovery: Arc<dyn ObjectReadTransport>,
    contract: Contract,
    reader: EvidenceReader,
}
/// Read-side composition, with the native projection selected by the front door.
pub struct EvidenceRuntime {
    pipeline: Arc<culprit_checks::Pipeline>,
    roster: Arc<Roster>,
    projection: Arc<BuiltinWarehouseProjection>,
    stores: ReadOnlyStores,
}

impl EvidenceRuntime {
    pub fn new(roster: Arc<Roster>, projection: BuiltinWarehouseProjection) -> Self {
        Self {
            pipeline: Arc::new(culprit_checks::Pipeline::builtin()),
            roster,
            projection: Arc::new(projection),
            stores: ReadOnlyStores::new(builtin_store_registry()),
        }
    }

    pub fn empty(roster: Arc<Roster>, projection: BuiltinWarehouseProjection) -> Self {
        Self {
            pipeline: Arc::new(culprit_checks::Pipeline::builtin()),
            roster,
            projection: Arc::new(projection),
            stores: ReadOnlyStores::default(),
        }
    }

    pub fn with_credentials(mut self, credentials: Arc<dyn culprit_auth::CredentialResolver>) -> Self {
        self.stores = self.stores.with_credentials(credentials);
        self
    }

    pub fn with_aws_command_runner(mut self, runner: Arc<dyn culprit_auth::CommandRunner>) -> Self {
        self.stores = self.stores.with_aws_command_runner(runner);
        self
    }

    pub fn with_recovery_provider(mut self, provider: Arc<dyn EvidenceRecoveryProvider>) -> Result<Self> {
        self.stores = self.stores.with_recovery_provider(provider)?;
        Ok(self)
    }

    pub fn with_evidence_store_provider(mut self, provider: Arc<dyn EvidenceStoreProvider>) -> Result<Self> {
        self.stores = self.stores.with_evidence_store_provider(provider)?;
        Ok(self)
    }

    pub fn query_assets(&self, config: &EvidenceConfig, binding: QueryHelperBinding) -> Result<QueryHelperAssets> {
        self.stores.query_assets(config, binding)
    }

    pub fn archive_settings(&self, config: &EvidenceConfig) -> Result<(Value, Value)> {
        self.stores.archive_settings(config)
    }

    pub fn evidence(&self, config: &EvidenceConfig) -> Result<EvidenceService> {
        Ok(self.compose(self.stores.open(config, self.projection.clone())?))
    }

    pub fn evidence_with_credentials(
        &self,
        config: &EvidenceConfig,
        credentials: Arc<dyn culprit_auth::CredentialResolver>,
    ) -> Result<EvidenceService> {
        Ok(self.compose(self.stores.open_with(config, credentials, self.projection.clone())?))
    }

    fn compose(&self, backend: EvidenceBackend<BuiltinWarehouseProjection>) -> EvidenceService {
        EvidenceService {
            pipeline: self.pipeline.clone(),
            roster: self.roster.clone(),
            recovery: backend.recovery,
            contract: backend.contract,
            reader: backend.reader,
            projection: backend.projection,
        }
    }
}

fn builtin_store_providers() -> Vec<Arc<dyn EvidenceStoreProvider>> {
    vec![
        #[cfg(feature = "warehouse-adx")]
        Arc::new(culprit_store_adx::READ),
        #[cfg(feature = "warehouse-clickhouse")]
        Arc::new(culprit_store_clickhouse::READ),
    ]
}

pub fn builtin_store_registry() -> stores::StoreRegistry {
    let mut stores = stores::StoreRegistry::default();
    for provider in builtin_store_providers() {
        stores.register(provider).expect("built-in store kinds are valid and unique");
    }
    stores
}

#[cfg(test)]
#[test]
fn built_in_kinds_match_catalog() {
    let expected: &[&str] = &[
        #[cfg(feature = "warehouse-adx")]
        "adx",
        #[cfg(feature = "warehouse-clickhouse")]
        "clickhouse",
    ];
    let providers = builtin_store_providers();
    let kinds: Vec<_> = providers.iter().map(|provider| provider.name()).collect();
    assert_eq!(kinds, expected);
}

impl EvidenceService {
    pub fn roster(&self) -> &Roster {
        &self.roster
    }

    pub fn pipeline(&self) -> &culprit_checks::Pipeline {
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
        culprit_synthesis::collected_resources::admit_captures_in([&capture], self.roster())?;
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

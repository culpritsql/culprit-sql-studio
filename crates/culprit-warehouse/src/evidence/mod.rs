//! Read existing committed captures without creating history, acquiring write ownership or opening a source database.
mod artifacts;
pub use artifacts::{WindowArtifactChoice, window_artifact_choices};
mod catalog;
pub use catalog::Analysis;
mod config;
mod fleet;
mod incidents;
pub use incidents::{IncidentRequest, NamedWindowQuery};
mod query_helpers;
mod recovery;
mod resources;
mod session;
pub use recovery::EvidenceRecoveryProvider;
pub mod stores;
pub use config::{EvidenceConfig, EvidenceStoreConfig};
pub use session::{EvidenceMetadataLookup, EvidenceReadPermit, EvidenceSession, ReadFence};
pub use stores::EvidenceStoreProvider;

use culprit_evidence::analytical::evidence::EvidenceCapture;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_evidence::analytical::query_helpers::{QueryHelperAssets, QueryHelperBinding};
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::object_store::transport::ObjectReadTransport;
use culprit_model::{Error, Result, Roster, StoreKind, error_detail::DeliveryProblem, valid_digest};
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
    roster: Arc<Roster>,
    recovery: Arc<dyn ObjectReadTransport>,
    contract: Contract,
    reader: EvidenceReader,
}
/// Source-free warehouse/recovery composition. It has no source inventory, Outbox, scheduler or write owner.
pub struct EvidenceRuntime {
    pipeline: Arc<culprit_checks::Pipeline>,
    roster: Arc<Roster>,
    recovery: recovery::RecoveryRegistry,
    evidence_stores: stores::StoreRegistry,
    credentials: Option<Arc<dyn culprit_auth::CredentialResolver>>,
    aws_runner: Option<Arc<dyn culprit_auth::CommandRunner>>,
}
impl EvidenceRuntime {
    pub fn new(roster: Arc<Roster>) -> Self {
        Self {
            pipeline: Arc::new(culprit_checks::Pipeline::builtin()),
            roster,
            recovery: recovery::RecoveryRegistry::builtins(),
            evidence_stores: stores::StoreRegistry::builtins(),
            credentials: None,
            aws_runner: None,
        }
    }

    pub fn empty(roster: Arc<Roster>) -> Self {
        Self {
            pipeline: Arc::new(culprit_checks::Pipeline::builtin()),
            roster,
            recovery: Default::default(),
            evidence_stores: Default::default(),
            credentials: None,
            aws_runner: None,
        }
    }
    pub fn with_credentials(mut self, credentials: Arc<dyn culprit_auth::CredentialResolver>) -> Self {
        self.credentials = Some(credentials);
        self
    }
    pub fn with_aws_command_runner(mut self, runner: Arc<dyn culprit_auth::CommandRunner>) -> Self {
        self.aws_runner = Some(runner);
        self
    }
    pub fn with_recovery_provider(mut self, provider: Arc<dyn EvidenceRecoveryProvider>) -> Result<Self> {
        self.recovery.register(provider)?;
        Ok(self)
    }
}
impl EvidenceRuntime {
    pub fn with_evidence_store_provider(mut self, provider: Arc<dyn EvidenceStoreProvider>) -> Result<Self> {
        self.evidence_stores.register(provider)?;
        Ok(self)
    }

    pub fn query_assets(&self, config: &EvidenceConfig, binding: QueryHelperBinding) -> Result<QueryHelperAssets> {
        let store = self.evidence_stores.provider(&config.warehouse.provider)?;
        let build = store.query_assets().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        build(binding)
    }

    /// Public settings come from the same registered decoders used to open readers.
    pub fn archive_settings(&self, config: &EvidenceConfig) -> Result<(Value, Value)> {
        let store = &config.warehouse;
        let recovery = &config.recovery;
        let warehouse =
            self.evidence_stores.provider(&store.provider)?.archive_settings(&store.options, &store.credential)?;
        let recovery =
            self.recovery.provider(&recovery.provider)?.archive_settings(&recovery.options, &recovery.credential)?;
        Ok((warehouse, recovery))
    }

    /// Configures only warehouse and recovery identities. No source, runtime directory or remote history is opened.
    pub fn evidence(&self, config: &EvidenceConfig) -> Result<EvidenceService> {
        let credentials: Arc<dyn culprit_auth::CredentialResolver> = match &self.credentials {
            Some(credentials) => credentials.clone(),
            None => Arc::new(config.credentials(self.aws_runner.clone())?),
        };
        self.evidence_with_credentials(config, credentials)
    }
    pub fn evidence_with_credentials(
        &self,
        config: &EvidenceConfig,
        credentials: Arc<dyn culprit_auth::CredentialResolver>,
    ) -> Result<EvidenceService> {
        let recovery = self.recovery.configure(&config.recovery, credentials.as_ref())?;
        let store = self.evidence_stores.configure(&config.warehouse, credentials.as_ref())?;
        let contract = Contract::new(
            config.pipeline.clone(),
            config.shard.clone(),
            store.destination().into(),
            store.catalog().digest().into(),
        )?;
        let reader = EvidenceReader::new(store, Arc::new(ProjectionIndexes::new(recovery.clone())));
        Ok(EvidenceService { pipeline: self.pipeline.clone(), roster: self.roster.clone(), recovery, contract, reader })
    }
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

fn store_kind(name: &str) -> Result<StoreKind> {
    if !crate::recovery_config::valid_provider_name(name) {
        return Err(invalid());
    }
    StoreKind::parse(name).map_err(|_| invalid())
}

#[cfg(test)]
mod adapter_tests;
#[cfg(test)]
mod boundary_tests;

#[cfg(test)]
mod roster_tests;

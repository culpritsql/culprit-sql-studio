//! Physical warehouse writes. Recovery and publication policy stay with the delivery host.
use super::read_store::AnalyticalReadStore;
use crate::delivery::recovery::RangeProof;
use async_trait::async_trait;
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use serde::{Deserialize, Serialize};
use std::{path::Path, sync::Arc};

/// A store's write registration shares its kind with the corresponding read registration.
pub trait StoreWriteProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn deployment_assets(&self, replicated: bool) -> Result<StoreDeployment>;
}

pub struct StoreDeployment {
    pub document: serde_json::Value,
    pub script: String,
}

impl StoreDeployment {
    pub fn from_assets(assets: &impl Serialize, script: String) -> Result<Self> {
        let document = serde_json::to_value(assets)
            .map_err(|_| culprit_model::Error::internal(culprit_model::t!("collection.manifest_failed")))?;
        Ok(Self { document, script })
    }
}

/// The store owns decoding and validation of its write configuration.
pub trait StoreWriteOptions {
    fn configure_target(
        &self,
        credentials: Arc<dyn culprit_protocol::CredentialResolver>,
        validation: Arc<dyn crate::delivery::object_store::transport::ObjectTransport>,
    ) -> Result<Box<dyn StoreWriteDestination>>;
}

/// A configured write target can be inspected before any delivery session is opened.
pub trait StoreWriteDestination: Send + Sync {
    /// What an operator calls this kind of warehouse.
    fn store(&self) -> &'static str;
    fn destination(&self) -> &str;
    fn schema_digest(&self) -> &str;
    /// The pause before accepted rows are looked for, and between two looks. None keeps the delivery host's own.
    fn visibility_check_ms(&self) -> Option<u32> {
        None
    }
    fn visibility_timeout_ms(&self) -> Option<u32> {
        None
    }
    fn staging_scope(&self) -> Option<&str> {
        None
    }
    fn open(self: Box<Self>) -> Result<OpenedStore>;
}

pub struct OpenedStore {
    pub store: Arc<dyn AnalyticalStore>,
    pub indexes: super::indexes::ProjectionIndexWriter,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeliveryAttempt {
    pub id: String,
    pub ordinal: u32,
}
impl DeliveryAttempt {
    pub fn validate(&self) -> Result<()> {
        if self.ordinal == 0 || self.id.len() != 32 || !self.id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "delivery.attempt.identity_shape"));
        }
        Ok(())
    }
    pub fn new(ordinal: u32) -> Result<Self> {
        if ordinal == 0 {
            return Err(locate_error!(DeliveryProblem::NotReady.error()));
        }
        Ok(Self { id: culprit_admission::durable_fs::random_id()?, ordinal })
    }
}
/// What is known about a write that was sent. When the destination proves that it stored nothing, the write is an
/// error with the destination's reason instead, and is sent again later.
#[derive(Clone, Debug)]
pub enum Submission {
    Accepted,
    Unknown,
}
/// A prepared batch whose owner keeps its file alive through transport.
pub trait BatchUpload: Send + Sync {
    fn path(&self) -> &Path;
    fn table(&self) -> &str;
    fn batch_id(&self) -> &str;
    fn bytes(&self) -> u64;
    fn sha256(&self) -> &str;
}

/// Native warehouse operations. Implementations own wire/query details; no lifecycle or receipt policy is delegated.
#[async_trait]
pub trait AnalyticalStore: AnalyticalReadStore {
    async fn dispatch(
        &self,
        range: &dyn RangeProof,
        attempt: &DeliveryAttempt,
        batch: Arc<dyn BatchUpload>,
    ) -> Result<Submission>;
    async fn publish(&self, range: &dyn RangeProof, attempt: &DeliveryAttempt, id: &str, bytes: Vec<u8>) -> Result<()>;
}

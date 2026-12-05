//! Physical warehouse writes. Recovery and publication policy stay with the delivery host.
use super::read_store::AnalyticalReadStore;
use crate::delivery::recovery::RangeProof;
use async_trait::async_trait;
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use serde::{Deserialize, Serialize};
use std::{path::Path, sync::Arc};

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
#[derive(Clone, Debug)]
pub enum Submission {
    Accepted,
    Unknown,
    Rejected,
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
    fn polling_mode(&self) -> &'static str;
    async fn dispatch(
        &self,
        range: &dyn RangeProof,
        attempt: &DeliveryAttempt,
        batch: Arc<dyn BatchUpload>,
    ) -> Result<Submission>;
    async fn publish(&self, range: &dyn RangeProof, attempt: &DeliveryAttempt, id: &str, bytes: Vec<u8>) -> Result<()>;
}

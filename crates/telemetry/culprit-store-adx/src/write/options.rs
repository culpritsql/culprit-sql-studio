use super::{BatchingWindow, Staging, WRITE};
use crate::client::AdxConfig;
use culprit_auth::CredentialResolver;
use culprit_evidence::{
    analytical::write_store::{StoreWriteDestination, StoreWriteOptions},
    delivery::object_store::{provider::StagingLocation, transport::ObjectTransport},
};
use culprit_model::Result;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteOptions<Ready> {
    pub query: AdxConfig,
    pub credential: String,
    pub delivery: AdxDeliveryConfig<Ready>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "Ready: Deserialize<'de>"))]
pub struct AdxDeliveryConfig<Ready> {
    pub credential: String,
    #[serde(default)]
    pub transport: AdxDeliveryTransport<Ready>,
    /// The `MaximumBatchingTimeSpan` that the operator gave every Culprit table. Omit it for ADX's own five minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batching_window_seconds: Option<u32>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum AdxDeliveryTransport<Ready> {
    Queued {
        #[serde(default)]
        endpoint: Option<String>,
    },
    EventGrid {
        ready: Ready,
    },
}

impl<Ready> Default for AdxDeliveryTransport<Ready> {
    fn default() -> Self {
        Self::Queued { endpoint: None }
    }
}

impl<Ready: StagingLocation> StoreWriteOptions for WriteOptions<Ready> {
    fn configure_target(
        &self,
        credentials: Arc<dyn CredentialResolver>,
        validation: Arc<dyn ObjectTransport>,
    ) -> Result<Box<dyn StoreWriteDestination>> {
        let query = credentials.bearer(&self.credential)?;
        let delivery = &self.delivery;
        let staging = match &delivery.transport {
            AdxDeliveryTransport::Queued { endpoint } => {
                Staging::Queued { endpoint: endpoint.as_deref(), credential: credentials.bearer(&delivery.credential)? }
            }
            AdxDeliveryTransport::EventGrid { ready } => {
                let target = ready.configure_staging(&delivery.credential, credentials.as_ref())?;
                Staging::EventGrid { ready: target.transport, access_scope: target.access_scope }
            }
        };
        let batching = delivery.batching_window_seconds.map(BatchingWindow::from_seconds).transpose()?;
        Ok(Box::new(WRITE.configure(&self.query, query, staging, batching.unwrap_or_default(), validation)?))
    }
}

//! Cloud discovery and metrics are independent provider roles. Native adapters receive bounded host transports;
//! they never discover executables, identities or secret stores.
pub mod discovery;
pub mod metrics;
pub mod posture;
pub mod providers;
use async_trait::async_trait;
use culprit_model::error::HttpFailure;
use culprit_model::{
    Roster,
    error::{Error, ErrorCode, Result},
    t,
};
pub use discovery::{Cloud, DiscoveredDatabase, DiscoveryResult};
pub use metrics::MetricsRequest;
pub use providers::{AwsCloud, AzureCloud};
use serde_json::Value;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct CloudConnection {
    pub name: String,
    pub engine_tag: String,
    /// The historical engine label used in the metrics cache key.
    pub cache_engine_label: &'static str,
    pub host_policy: CloudHostPolicy,
    pub host: String,
    pub database: Option<String>,
}
/// Facts supplied by the caller for one admitted engine. Cloud adapters need no profile lookup.
#[derive(Clone, Copy, Debug)]
pub struct CloudHostPolicy {
    pub entra_suffixes: &'static [&'static str],
    pub azure_resource_type: Option<&'static str>,
}

pub struct JsonReply {
    pub status: u16,
    pub json: Value,
}
#[async_trait]
pub trait CloudHttp: Send + Sync {
    async fn get_bearer(&self, url: &str, token: &culprit_model::Secret, max_bytes: u64) -> Result<JsonReply>;

    /// Retain the failure class from headers when the transport can observe them.
    async fn get_bearer_observed(
        &self,
        url: &str,
        token: &culprit_model::Secret,
        max_bytes: u64,
    ) -> Result<(JsonReply, HttpFailure)> {
        let reply = self.get_bearer(url, token, max_bytes).await?;
        let failure = HttpFailure::from_status(reply.status);
        Ok((reply, failure))
    }
}
#[derive(Default)]
pub struct DiscoveryRequest {
    pub terms: Vec<String>,
    pub regions: Vec<String>,
}
#[async_trait]
pub trait DiscoveryProvider: Send + Sync {
    fn cloud(&self) -> Cloud;
    async fn discover(&self, request: &DiscoveryRequest) -> Result<DiscoveryResult>;
}
/// Resolved metadata is private to its provider. Consumers store and return it without interpreting native fields.
#[async_trait]
pub trait MetricsProvider: Send + Sync {
    fn name(&self) -> &str;
    fn recognizes(&self, connection: &CloudConnection) -> bool;
    async fn resolve(&self, connection: &CloudConnection) -> Result<Value>;
    async fn read(&self, metadata: &Value, start: f64, end: f64) -> Result<culprit_model::cloud::CloudSignals>;
    /// An independent database count. Native deadlock graphs can cover only part of the scan.
    async fn deadlock_total(
        &self,
        _connection: &CloudConnection,
        _server: &culprit_model::ServerInfo,
        _taken_at: &str,
        _minutes: u32,
    ) -> Result<Option<culprit_model::deadlock::CloudDeadlockTotal>> {
        Ok(None)
    }
}
#[async_trait]
pub trait PostureProvider: Send + Sync {
    fn name(&self) -> &str;
    fn recognizes(&self, connection: &CloudConnection) -> bool;
    async fn read_posture(&self, connection: &CloudConnection) -> Result<culprit_model::posture::PostureSnapshot>;
}
pub trait MetricsCache: Send + Sync {
    fn read(&self) -> Option<Vec<u8>>;
    fn write(&self, bytes: &[u8]);
    /// A cached fetch satisfied the requested interval and resolution.
    fn hit(&self) {}
    /// The provider returned measurements but their cache representation could not be encoded.
    fn encoding_failed(&self) {}
}
enum DiscoveryBackend {
    Azure(Arc<AzureCloud>),
    Aws(Arc<AwsCloud>),
    Extension(Arc<dyn DiscoveryProvider>),
}

impl DiscoveryBackend {
    fn cloud(&self) -> Cloud {
        match self {
            Self::Azure(_) => Cloud::Azure,
            Self::Aws(_) => Cloud::Aws,
            Self::Extension(provider) => provider.cloud(),
        }
    }

    async fn discover(
        &self,
        request: &DiscoveryRequest,
        scope: discovery::DiscoveryScope<'_>,
    ) -> Result<DiscoveryResult> {
        match self {
            Self::Azure(provider) => discovery::azure_in(provider, &request.terms, scope).await,
            Self::Aws(provider) => discovery::aws_rds_in(provider, &request.regions, &request.terms, scope).await,
            Self::Extension(provider) => provider.discover(request).await,
        }
    }
}

#[derive(Default)]
pub struct CloudServices {
    discovery: Vec<DiscoveryBackend>,
    metrics: Vec<Arc<dyn MetricsProvider>>,
    posture: Vec<Arc<dyn PostureProvider>>,
}
impl CloudServices {
    pub fn with_discovery_provider(self, provider: Arc<dyn DiscoveryProvider>) -> Self {
        self.with_discovery(DiscoveryBackend::Extension(provider))
    }
    pub fn with_azure_discovery(self, provider: Arc<AzureCloud>) -> Self {
        self.with_discovery(DiscoveryBackend::Azure(provider))
    }
    pub fn with_aws_discovery(self, provider: Arc<AwsCloud>) -> Self {
        self.with_discovery(DiscoveryBackend::Aws(provider))
    }
    fn with_discovery(mut self, provider: DiscoveryBackend) -> Self {
        self.discovery.retain(|current| current.cloud() != provider.cloud());
        self.discovery.push(provider);
        self
    }
    pub fn with_metrics_provider(mut self, provider: Arc<dyn MetricsProvider>) -> Self {
        self.metrics.retain(|current| current.name() != provider.name());
        self.metrics.push(provider);
        self
    }
    pub fn with_posture_provider(mut self, provider: Arc<dyn PostureProvider>) -> Self {
        self.posture.retain(|current| current.name() != provider.name());
        self.posture.push(provider);
        self
    }
    pub async fn posture(&self, connection: &CloudConnection) -> Result<culprit_model::posture::PostureSnapshot> {
        let provider = self.posture.iter().find(|provider| provider.recognizes(connection)).ok_or_else(|| {
            Error::new(ErrorCode::Unsupported, t!("engine.cloud.not_cloud", name = &connection.name))
                .with_hint(t!("engine.cloud.not_cloud_hint"))
        })?;
        provider.read_posture(connection).await
    }
    pub async fn discover_in(
        &self,
        cloud: Cloud,
        request: &DiscoveryRequest,
        roster: &Roster,
    ) -> Result<DiscoveryResult> {
        let mut result = self.discover_with_scope(cloud, request, discovery::DiscoveryScope::Preview(roster)).await?;
        result.items.retain(|row| roster.resolve(&row.engine).is_ok());
        Ok(result)
    }
    /// Keep all discovered rows until the inventory planner can check completeness and target ownership.
    pub async fn discover_inventory_in(
        &self,
        cloud: Cloud,
        request: &DiscoveryRequest,
        roster: &Roster,
    ) -> Result<discovery::InventoryDiscovery> {
        self.discover_with_scope(cloud, request, discovery::DiscoveryScope::Inventory(roster))
            .await
            .map(discovery::InventoryDiscovery)
    }

    async fn discover_with_scope(
        &self,
        cloud: Cloud,
        request: &DiscoveryRequest,
        scope: discovery::DiscoveryScope<'_>,
    ) -> Result<DiscoveryResult> {
        self.discovery
            .iter()
            .find(|provider| provider.cloud() == cloud)
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("engine.discover.unavailable")))?
            .discover(request, scope)
            .await
    }
    fn metrics_for(&self, connection: &CloudConnection) -> Option<&dyn MetricsProvider> {
        self.metrics.iter().find(|p| p.recognizes(connection)).map(AsRef::as_ref)
    }
    pub async fn deadlock_total(
        &self,
        connection: &CloudConnection,
        server: &culprit_model::ServerInfo,
        taken_at: &str,
        minutes: u32,
    ) -> Result<Option<culprit_model::deadlock::CloudDeadlockTotal>> {
        let Some(provider) = self.metrics_for(connection) else { return Ok(None) };
        metrics::timed(provider.deadlock_total(connection, server, taken_at, minutes)).await
    }
    pub fn recognizes(&self, connection: &CloudConnection) -> bool {
        self.metrics_for(connection).is_some()
    }
    pub fn recognizes_posture(&self, connection: &CloudConnection) -> bool {
        self.posture.iter().any(|provider| provider.recognizes(connection))
    }
    pub async fn signals(
        &self,
        cache: &dyn MetricsCache,
        connection: &CloudConnection,
        start: f64,
        end: f64,
        refresh: bool,
    ) -> Result<culprit_model::cloud::CloudSignals> {
        self.read_signals(cache, connection, MetricsRequest { start, end, refresh, rolling: false }).await
    }

    pub async fn read_signals(
        &self,
        cache: &dyn MetricsCache,
        connection: &CloudConnection,
        request: MetricsRequest,
    ) -> Result<culprit_model::cloud::CloudSignals> {
        let provider = self.metrics_for(connection).ok_or_else(|| {
            Error::new(ErrorCode::Unsupported, t!("engine.cloud.not_cloud", name = &connection.name))
                .with_hint(t!("engine.cloud.not_cloud_hint"))
        })?;
        metrics::signals(provider, cache, connection, request).await
    }
}

#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;

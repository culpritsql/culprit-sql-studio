//! Cloud discovery and metrics are independent provider roles. Native adapters receive bounded host transports;
//! they never discover executables, identities or secret stores.
pub mod discovery;
pub mod metrics;
pub mod posture;
pub mod providers;
use async_trait::async_trait;
use culprit_model::error::HttpFailure;
use culprit_model::{
    Profile, Roster,
    error::{Error, ErrorCode, Result},
    profile::FlexibleIoMetric,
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
    /// Azure's own service for this engine.
    pub azure: Option<AzureService>,
}

#[derive(Clone, Copy, Debug)]
pub struct AzureService {
    pub resource_type: &'static str,
    /// Such as `Azure Database for MySQL`.
    pub label: &'static str,
    /// `None` unless the service runs flexible servers.
    pub flexible_io: Option<FlexibleIoMetric>,
}

impl CloudHostPolicy {
    pub fn new(profile: &Profile) -> Self {
        let azure = profile.azure_discovery().map(|azure| AzureService {
            resource_type: azure.resource_type,
            label: profile.azure_database_label(),
            flexible_io: azure.flexible.map(|flexible| flexible.io_metric),
        });
        Self { entra_suffixes: profile.entra_allowed_host_suffixes(), azure }
    }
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
}
/// What a cloud's own interface says about a server.
#[derive(Clone, Debug, Default)]
pub struct CloudPosture {
    pub facts: culprit_model::posture::PostureSnapshot,
    /// The reads that the cloud can answer in place of the database, each with why it had no answer.
    pub sources: Vec<culprit_model::coverage::SourceOutcome>,
}

impl From<culprit_model::posture::PostureSnapshot> for CloudPosture {
    fn from(facts: culprit_model::posture::PostureSnapshot) -> Self {
        Self { facts, sources: Vec::new() }
    }
}

#[async_trait]
pub trait PostureProvider: Send + Sync {
    fn name(&self) -> &str;
    fn recognizes(&self, connection: &CloudConnection) -> bool;
    async fn read_posture(&self, connection: &CloudConnection) -> Result<CloudPosture>;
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
    pub async fn posture(&self, connection: &CloudConnection) -> Result<CloudPosture> {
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
    pub fn recognizes(&self, connection: &CloudConnection) -> bool {
        self.metrics.iter().any(|provider| provider.recognizes(connection))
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
        let provider = self.metrics.iter().find(|provider| provider.recognizes(connection)).ok_or_else(|| {
            Error::new(ErrorCode::Unsupported, t!("engine.cloud.not_cloud", name = &connection.name))
                .with_hint(t!("engine.cloud.not_cloud_hint"))
        })?;
        metrics::signals(provider.as_ref(), cache, connection, request).await
    }
}

#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;

//! Native Azure and AWS cloud adapters implement the same independent discovery and metrics contracts.

use crate::*;
use culprit_auth::{BearerTokenProvider, CommandClient, CommandRunner};
use culprit_model::{
    error::{Error, Result},
    t,
};

pub struct AzureCloud {
    pub(crate) commands: Arc<dyn CommandRunner>,
    pub(crate) tokens: Arc<dyn BearerTokenProvider>,
    pub(crate) http: Arc<dyn CloudHttp>,
}
impl AzureCloud {
    pub fn new(
        commands: Arc<dyn CommandRunner>,
        tokens: Arc<dyn BearerTokenProvider>,
        http: Arc<dyn CloudHttp>,
    ) -> Self {
        Self { commands, tokens, http }
    }
}
pub struct AwsCloud {
    pub(crate) commands: Arc<dyn CommandClient>,
}
impl AwsCloud {
    pub fn new(commands: Arc<dyn CommandClient>) -> Self {
        Self { commands }
    }
}

#[async_trait]
impl MetricsProvider for AzureCloud {
    fn name(&self) -> &str {
        "azure-monitor-v1"
    }
    fn recognizes(&self, connection: &CloudConnection) -> bool {
        matches!(
            metrics::target(connection),
            Some(metrics::Target::AzureSql { .. } | metrics::Target::AzureFlexible { .. })
        )
    }
    async fn resolve(&self, connection: &CloudConnection) -> Result<Value> {
        let target = metrics::target(connection).ok_or_else(invalid)?;
        let resource = match &target {
            metrics::Target::AzureSql { server, database } => {
                metrics::azure::resolve_azure_sql(self, server, database).await?
            }
            metrics::Target::AzureFlexible { engine, server } => {
                metrics::azure::resolve_azure_flexible(self, engine, server).await?
            }
            _ => return Err(invalid()),
        };
        serde_json::to_value((target, resource)).map_err(|_| invalid())
    }
    async fn read(&self, metadata: &Value, start: f64, end: f64) -> Result<culprit_model::cloud::CloudSignals> {
        let (target, resource): (metrics::Target, metrics::Resource) =
            serde_json::from_value(metadata.clone()).map_err(|_| invalid())?;
        if !matches!(target, metrics::Target::AzureSql { .. } | metrics::Target::AzureFlexible { .. }) {
            return Err(invalid());
        }
        metrics::azure::azure_signals(self, &target, &resource, start, end).await
    }

    async fn deadlock_total(
        &self,
        connection: &CloudConnection,
        server: &culprit_model::ServerInfo,
        taken_at: &str,
        minutes: u32,
    ) -> Result<Option<culprit_model::deadlock::CloudDeadlockTotal>> {
        let Some(metrics::Target::AzureSql { server: host, database }) = metrics::target(connection) else {
            return Ok(None);
        };
        if !server.platform.is_some_and(culprit_model::Platform::is_azure_sql_database)
            || !server.database.eq_ignore_ascii_case(&database)
        {
            return Ok(None);
        }
        metrics::azure::deadlock_total(self, &host, &database, taken_at, minutes).await.map(Some)
    }
}
#[async_trait]
impl MetricsProvider for AwsCloud {
    fn name(&self) -> &str {
        "cloudwatch-rds-v1"
    }
    fn recognizes(&self, connection: &CloudConnection) -> bool {
        matches!(metrics::target(connection), Some(metrics::Target::Rds { .. }))
    }
    async fn resolve(&self, connection: &CloudConnection) -> Result<Value> {
        let Some(metrics::Target::Rds { region, id, cluster, reader }) = metrics::target(connection) else {
            return Err(invalid());
        };
        let resource = metrics::aws::resolve_rds(self, &region, &id, cluster, reader).await?;
        serde_json::to_value(resource).map_err(|_| invalid())
    }
    async fn read(&self, metadata: &Value, start: f64, end: f64) -> Result<culprit_model::cloud::CloudSignals> {
        let resource: metrics::Resource = serde_json::from_value(metadata.clone()).map_err(|_| invalid())?;
        metrics::aws::rds_signals(self, &resource, start, end).await
    }
}
#[async_trait]
impl PostureProvider for AzureCloud {
    fn name(&self) -> &str {
        "azure-posture-v1"
    }
    fn recognizes(&self, connection: &CloudConnection) -> bool {
        MetricsProvider::recognizes(self, connection)
    }
    async fn read_posture(&self, connection: &CloudConnection) -> Result<culprit_model::posture::PostureSnapshot> {
        posture::read_azure_posture(self, connection).await
    }
}
#[async_trait]
impl PostureProvider for AwsCloud {
    fn name(&self) -> &str {
        "aws-rds-posture-v1"
    }
    fn recognizes(&self, connection: &CloudConnection) -> bool {
        MetricsProvider::recognizes(self, connection)
    }
    async fn read_posture(&self, connection: &CloudConnection) -> Result<culprit_model::posture::PostureSnapshot> {
        posture::read_aws_posture(self, connection).await
    }
}
fn invalid() -> Error {
    Error::invalid(t!("engine.credentials.invalid_profile"))
}

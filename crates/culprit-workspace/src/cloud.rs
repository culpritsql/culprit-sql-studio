//! Cloud adapter composition and private filesystem cache. Native discovery, metrics and assessment live outside the engine.
#[cfg(any(feature = "auth-azure", feature = "auth-aws"))]
use crate::credentials;
use crate::{EffectReceipt, RequestOperation, private_fs};
use culprit_cloud::{CloudConnection, CloudHostPolicy, CloudServices, MetricsCache};
#[cfg(feature = "auth-azure")]
use culprit_cloud::{CloudHttp, JsonReply};
#[cfg(feature = "auth-azure")]
use culprit_model::error::HttpFailure;
use culprit_model::{
    ResolvedEngine,
    cloud::CloudSignals,
    error::{Error, ErrorCode, Result},
    i18n::Message,
    message,
};
use std::path::Path;
#[cfg(any(feature = "auth-azure", feature = "auth-aws"))]
use std::sync::Arc;

#[cfg(feature = "auth-azure")]
struct Http;
#[cfg(feature = "auth-azure")]
#[async_trait::async_trait]
impl CloudHttp for Http {
    async fn get_bearer(&self, url: &str, token: &culprit_model::Secret, max_bytes: u64) -> Result<JsonReply> {
        self.get_bearer_observed(url, token, max_bytes).await.map(|(reply, _)| reply)
    }

    async fn get_bearer_observed(
        &self,
        url: &str,
        token: &culprit_model::Secret,
        max_bytes: u64,
    ) -> Result<(JsonReply, HttpFailure)> {
        let reply = crate::http::get_bearer_limited(url.into(), token.copy_secret(), max_bytes).await?;
        Ok((JsonReply { status: reply.status, json: reply.json }, reply.failure))
    }
}
pub(crate) fn services() -> CloudServices {
    let services = CloudServices::default();
    #[cfg(feature = "auth-azure")]
    let services = {
        let azure = Arc::new(culprit_cloud::AzureCloud::new(
            credentials::azure_commands(),
            Arc::new(credentials::azure_cli()),
            Arc::new(Http),
        ));
        services.with_azure_discovery(azure.clone()).with_metrics_provider(azure.clone()).with_posture_provider(azure)
    };
    #[cfg(feature = "auth-aws")]
    let services = {
        let aws = Arc::new(culprit_cloud::AwsCloud::new(Arc::new(credentials::aws())));
        services.with_aws_discovery(aws.clone()).with_metrics_provider(aws.clone()).with_posture_provider(aws)
    };
    services
}

/// Cloud providers can attach native diagnostics, CLI output or identifiers. Only a complete
/// argument-free catalog sentence can be copied into an event or persisted coverage note.
fn static_message(message: Message) -> Option<Message> {
    let Message::Catalog { arguments, .. } = &message else { return None };
    (arguments.is_empty() && message.is_catalog_message()).then_some(message)
}

pub(crate) fn unavailable(error: &Error) -> Message {
    let reason = static_message(error.message_source()).unwrap_or_else(|| match error.code {
        ErrorCode::PermissionDenied | ErrorCode::AuthFailed => message!("common.error.database.permission"),
        ErrorCode::Timeout => message!("common.error.database.timeout"),
        ErrorCode::NotFound => message!("common.error.database.missing_object"),
        _ => message!("common.error.database.other"),
    });
    match error.hint_source().and_then(static_message) {
        Some(hint) => message!("engine.events.cloud_unavailable_hint", error = reason, hint = hint),
        None => message!("engine.events.cloud_unavailable", error = reason),
    }
}

pub(crate) fn metadata(engine: ResolvedEngine, name: &str, host: &str, database: Option<&str>) -> CloudConnection {
    let profile = engine.spec();
    CloudConnection {
        name: name.into(),
        engine_tag: culprit_model::wire_name(&engine.id()),
        cache_engine_label: engine.label(),
        host_policy: CloudHostPolicy {
            entra_suffixes: profile.entra_allowed_host_suffixes(),
            azure_resource_type: profile.connection.azure_resource_type,
        },
        host: host.into(),
        database: database.map(str::to_string),
    }
}
struct Cache<'a> {
    directory: &'a Path,
    routes: &'a crate::connection::RouteStore,
    route: &'a crate::connection::SavedRoute,
}
impl MetricsCache for Cache<'_> {
    fn read(&self) -> Option<Vec<u8>> {
        const MAX_CLOUD_CACHE_BYTES: u64 = 16 * 1024 * 1024;
        crate::private_fs::read_regular_bounded(&self.directory.join("cloud.json"), MAX_CLOUD_CACHE_BYTES).ok()
    }
    fn write(&self, bytes: &[u8]) {
        let Ok(_lock) = self.routes.lock_current(self.route) else {
            RequestOperation::record(EffectReceipt::MeasurementsNotCached);
            return;
        };
        if RequestOperation::begin_commit().is_err() {
            RequestOperation::record(EffectReceipt::MeasurementsNotCached);
            return;
        }
        let saved = private_fs::create_dir(self.directory)
            .and_then(|_| private_fs::write_atomic(&self.directory.join("cloud.json"), bytes));
        RequestOperation::record(if saved.is_ok() {
            EffectReceipt::MeasurementsCached
        } else {
            EffectReceipt::MeasurementsNotCached
        });
    }
    fn hit(&self) {
        RequestOperation::record(EffectReceipt::CachedMeasurements);
    }
    fn encoding_failed(&self) {
        RequestOperation::record(EffectReceipt::MeasurementsNotCached);
    }
}
pub(crate) async fn signals(
    services: &CloudServices,
    scope: (&Path, &crate::connection::RouteStore, &crate::connection::SavedRoute),
    connection: &CloudConnection,
    start: f64,
    end: f64,
    refresh: bool,
) -> Result<CloudSignals> {
    let (directory, routes, route) = scope;
    let cache = Cache { directory, routes, route };
    services.signals(&cache, connection, start, end, refresh).await
}
#[cfg(test)]
mod tests;

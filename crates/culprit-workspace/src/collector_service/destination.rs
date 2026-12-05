//! The sole destination selection point. Secret references are resolved only when a sink is opened.
use super::config::TargetConfig;
use culprit_auth::CredentialResolver;
use culprit_collector_host::analytical::sink::AnalyticalSink;
use culprit_collector_host::delivery::driver::DeliveryPolicy;
use culprit_collector_host::delivery::recovery::RecoveryStore;
use culprit_core::Result;
use culprit_core::evidence::NativePublicationDomain;
use culprit_core::evidence::NativeRange;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::object_store::transport::ObjectTransport;
use std::{path::Path, sync::Arc};

pub(super) trait SinkFactory: Send + Sync {
    fn destination(&self) -> &str;
    fn schema_digest(&self) -> &str;
    fn delivery_policy(&self) -> DeliveryPolicy {
        DeliveryPolicy::default()
    }
    fn staging_scope(&self) -> Option<&str> {
        None
    }
    fn open(
        self: Box<Self>,
        contract: Contract,
        recovery: Arc<dyn RecoveryStore<NativeRange>>,
        scratch: &Path,
        publication: Arc<NativePublicationDomain>,
    ) -> Result<AnalyticalSink<NativeRange>>;
}
pub(super) fn configure(
    target: &TargetConfig,
    credentials: Arc<dyn CredentialResolver>,
    validation: Arc<dyn ObjectTransport>,
) -> Result<Box<dyn SinkFactory>> {
    match target {
        #[cfg(feature = "store-adx")]
        TargetConfig::Adx { query, credential, delivery } => {
            use super::config::AdxDeliveryTransport;
            use culprit_store_adx::write::Staging;

            let query_credential = credentials.bearer(credential)?;
            let delivery_credential = credentials.bearer(&delivery.credential)?;
            let staging = match &delivery.transport {
                AdxDeliveryTransport::Queued { endpoint } => {
                    Staging::Queued { endpoint: endpoint.as_deref(), credential: delivery_credential }
                }
                AdxDeliveryTransport::EventGrid { ready } => Staging::EventGrid {
                    ready: Arc::new(culprit_blob_azure::AzureBlobTransport::new(ready.clone(), delivery_credential)?),
                    access_scope: ready.access_scope()?,
                },
            };
            Ok(Box::new(culprit_store_adx::WRITE.configure(query, query_credential, staging, validation)?))
        }
        #[cfg(feature = "store-clickhouse")]
        TargetConfig::ClickHouse { query, credential, write } => Ok(Box::new(
            culprit_store_clickhouse::WRITE.configure(query, credential, *write, credentials, validation)?,
        )),
    }
}

#[cfg(feature = "store-adx")]
impl SinkFactory for culprit_store_adx::write::WriteDestination {
    fn destination(&self) -> &str {
        Self::destination(self)
    }
    fn schema_digest(&self) -> &str {
        Self::schema_digest(self)
    }
    fn delivery_policy(&self) -> DeliveryPolicy {
        DeliveryPolicy { visibility_timeout_ms: Some(Self::visibility_timeout_ms(self)), ..DeliveryPolicy::default() }
    }
    fn staging_scope(&self) -> Option<&str> {
        Self::staging_scope(self)
    }
    fn open(
        self: Box<Self>,
        contract: Contract,
        recovery: Arc<dyn RecoveryStore<NativeRange>>,
        scratch: &Path,
        publication: Arc<NativePublicationDomain>,
    ) -> Result<AnalyticalSink<NativeRange>> {
        let (store, indexes) = (*self).open()?;
        AnalyticalSink::new(
            contract,
            recovery,
            Arc::new(indexes),
            Arc::new(store),
            scratch,
            publication,
            culprit_core::evidence::publication_input,
        )
    }
}

#[cfg(feature = "store-clickhouse")]
impl SinkFactory for culprit_store_clickhouse::write::WriteDestination {
    fn destination(&self) -> &str {
        Self::destination(self)
    }
    fn schema_digest(&self) -> &str {
        Self::schema_digest(self)
    }
    fn open(
        self: Box<Self>,
        contract: Contract,
        recovery: Arc<dyn RecoveryStore<NativeRange>>,
        scratch: &Path,
        publication: Arc<NativePublicationDomain>,
    ) -> Result<AnalyticalSink<NativeRange>> {
        let (store, indexes) = (*self).open()?;
        AnalyticalSink::new(
            contract,
            recovery,
            Arc::new(indexes),
            Arc::new(store),
            scratch,
            publication,
            culprit_core::evidence::publication_input,
        )
    }
}

/// Deployment assets come from the writer registration, without opening a store or resolving credentials.
pub fn deployment_assets(kind: &culprit_model::StoreKind, replicated: bool) -> Result<(serde_json::Value, String)> {
    match kind.as_str() {
        #[cfg(feature = "store-adx")]
        "adx" if replicated => {
            Err(culprit_core::Error::invalid(culprit_core::t!("delivery.cli.replicated_requires_clickhouse")))
        }
        #[cfg(feature = "store-adx")]
        "adx" => {
            let assets = culprit_store_adx::WRITE.deployment()?;
            Ok((serialize_assets(&assets)?, assets.script()))
        }
        #[cfg(feature = "store-clickhouse")]
        "clickhouse" => {
            use culprit_store_clickhouse::deployment::TableLayout;
            let layout = if replicated { TableLayout::Replicated } else { TableLayout::SingleNode };
            let assets = culprit_store_clickhouse::WRITE.deployment(layout)?;
            Ok((serialize_assets(&assets)?, assets.script()))
        }
        _ => Err(culprit_core::telemetry::DeliveryProblem::UnsupportedSchema.error()),
    }
}

#[cfg(any(feature = "store-adx", feature = "store-clickhouse"))]
fn serialize_assets(assets: &impl serde::Serialize) -> Result<serde_json::Value> {
    serde_json::to_value(assets)
        .map_err(|_| culprit_core::Error::internal(culprit_core::t!("collection.manifest_failed")))
}

#[cfg(all(test, feature = "store-adx", feature = "store-clickhouse"))]
#[test]
fn deployment_assets_use_writer_layouts_without_credentials() {
    use culprit_model::StoreKind;

    let adx = StoreKind::parse("adx").unwrap();
    let clickhouse = StoreKind::parse("clickhouse").unwrap();
    let unsupported = StoreKind::parse("fixture").unwrap();
    assert!(deployment_assets(&adx, true).is_err());
    assert!(deployment_assets(&unsupported, false).is_err());
    let (result, script) = deployment_assets(&adx, false).unwrap();
    let expected = culprit_store_adx::WRITE.deployment().unwrap();
    assert_eq!(result, serde_json::to_value(&expected).unwrap());
    assert_eq!(script, expected.script());
    for (replicated, layout) in [
        (false, culprit_store_clickhouse::deployment::TableLayout::SingleNode),
        (true, culprit_store_clickhouse::deployment::TableLayout::Replicated),
    ] {
        let (result, script) = deployment_assets(&clickhouse, replicated).unwrap();
        let expected = culprit_store_clickhouse::WRITE.deployment(layout).unwrap();
        assert_eq!(result, serde_json::to_value(&expected).unwrap());
        assert_eq!(script, expected.script());
    }
}

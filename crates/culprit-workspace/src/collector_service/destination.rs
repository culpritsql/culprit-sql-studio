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

use culprit_evidence::analytical::write_store::{StoreWriteDestination, StoreWriteProvider};

pub(super) fn delivery_policy(destination: &dyn StoreWriteDestination) -> DeliveryPolicy {
    DeliveryPolicy { visibility_timeout_ms: destination.visibility_timeout_ms(), ..DeliveryPolicy::default() }
}

pub(super) fn open(
    destination: Box<dyn StoreWriteDestination>,
    contract: Contract,
    recovery: Arc<dyn RecoveryStore<NativeRange>>,
    scratch: &Path,
    publication: Arc<NativePublicationDomain>,
) -> Result<AnalyticalSink<NativeRange>> {
    let opened = destination.open()?;
    AnalyticalSink::new(
        contract,
        recovery,
        Arc::new(opened.indexes),
        opened.store,
        scratch,
        publication,
        culprit_core::evidence::publication_input,
    )
}

pub(super) fn configure(
    target: &TargetConfig,
    credentials: Arc<dyn CredentialResolver>,
    validation: Arc<dyn ObjectTransport>,
) -> Result<Box<dyn StoreWriteDestination>> {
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

const WRITERS: &[&dyn StoreWriteProvider] = &[
    #[cfg(feature = "store-adx")]
    &culprit_store_adx::WRITE,
    #[cfg(feature = "store-clickhouse")]
    &culprit_store_clickhouse::WRITE,
];

/// Resolve deployment assets without opening a store or resolving credentials.
pub fn deployment_assets(kind: &culprit_model::StoreKind, replicated: bool) -> Result<(serde_json::Value, String)> {
    let provider = WRITERS
        .iter()
        .find(|provider| provider.name() == kind.as_str())
        .ok_or_else(|| culprit_core::telemetry::DeliveryProblem::UnsupportedSchema.error())?;
    let assets = provider.deployment_assets(replicated)?;
    Ok((assets.document, assets.script))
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

//! The sole destination selection point. Secret references are resolved only when a sink is opened.
use super::config::TargetConfig;
use crate::collector::analytical::sink::AnalyticalSink;
use crate::collector::delivery::driver::DeliveryPolicy;
use crate::collector::delivery::recovery::RecoveryStore;
use crate::collector::delivery::worker::{DeliveryJournals, DeliveryWorker};
use crate::collector::outbox::OutboxDelivery;
use culprit_auth::CredentialResolver;
use culprit_core::evidence::NativePublicationDomain;
use culprit_core::evidence::NativeRange;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::mutations::Fence;
use culprit_evidence::delivery::object_store::transport::ObjectTransport;
use culprit_model::error::Result;
use culprit_store_registry::WRITERS;
use std::{path::Path, sync::Arc};

use culprit_evidence::analytical::write_store::StoreWriteDestination;

pub(super) fn delivery_policy(destination: &dyn StoreWriteDestination) -> DeliveryPolicy {
    DeliveryPolicy { visibility_timeout_ms: destination.visibility_timeout_ms(), ..DeliveryPolicy::default() }
}

pub(super) struct Publication {
    sink: AnalyticalSink<NativeRange>,
    recovery: Arc<dyn RecoveryStore<NativeRange>>,
    contract: Contract,
    policy: DeliveryPolicy,
}

impl Publication {
    pub fn worker<'a>(
        &'a self,
        outbox: OutboxDelivery,
        journals: DeliveryJournals<'a>,
        fence: Fence,
    ) -> Result<DeliveryWorker<'a, NativeRange>> {
        DeliveryWorker::new(outbox, journals, &*self.recovery, &self.sink, fence, self.contract.clone(), self.policy)
    }
}

pub(super) fn open(
    destination: Box<dyn StoreWriteDestination>,
    contract: Contract,
    recovery: Arc<dyn RecoveryStore<NativeRange>>,
    scratch: &Path,
    publication: Arc<NativePublicationDomain>,
) -> Result<Publication> {
    let policy = delivery_policy(destination.as_ref());
    let opened = destination.open()?;
    let sink = AnalyticalSink::new(
        contract.clone(),
        recovery.clone(),
        Arc::new(opened.indexes),
        opened.store,
        scratch,
        publication,
        culprit_core::evidence::publication_input,
    )?;
    Ok(Publication { sink, recovery, contract, policy })
}

pub(super) fn configure(
    target: &TargetConfig,
    credentials: Arc<dyn CredentialResolver>,
    validation: Arc<dyn ObjectTransport>,
) -> Result<Box<dyn StoreWriteDestination>> {
    target.write_options().configure_target(credentials, validation)
}

/// Installed write targets, in configuration order. The first is the default deployment.
pub fn installed_store_kinds() -> impl Iterator<Item = &'static str> {
    WRITERS.iter().map(|provider| provider.name())
}

/// Resolve deployment assets without opening a store or resolving credentials.
pub fn deployment_assets(kind: &culprit_model::StoreKind, replicated: bool) -> Result<(serde_json::Value, String)> {
    let provider = WRITERS
        .iter()
        .find(|provider| provider.name() == kind.as_str())
        .ok_or_else(|| culprit_model::error_detail::DeliveryProblem::UnsupportedSchema.error())?;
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

//! One roster supplies read registration, typed write configuration, and deployment selection.
macro_rules! registered_stores {
    ($($kind:ident, $read:literal, $write:literal, $adapter:ident, $options:ty;)+) => {
        #[cfg(feature = "analytical-delivery")]
        #[derive(serde::Serialize, serde::Deserialize)]
        #[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
        pub enum TargetConfig {
            $(#[cfg(feature = $write)] $kind($options),)+
        }

        #[cfg(feature = "analytical-delivery")]
        impl TargetConfig {
            pub fn write_options(&self) -> &dyn culprit_evidence::analytical::write_store::StoreWriteOptions {
                match *self {
                    $(#[cfg(feature = $write)] Self::$kind(ref options) => options,)+
                }
            }
        }

        #[cfg(feature = "analytical-delivery")]
        pub const WRITERS: &[&dyn culprit_evidence::analytical::write_store::StoreWriteProvider] = &[
            $(#[cfg(feature = $write)] &$adapter::WRITE,)+
        ];

        /// Install the read providers selected by this host's Cargo features.
        pub fn builtin_store_registry() -> culprit_warehouse::evidence::stores::StoreRegistry {
            let providers: Vec<std::sync::Arc<dyn culprit_evidence::adapter_registration::EvidenceStoreProvider>> = vec![
                $(#[cfg(feature = $read)] std::sync::Arc::new($adapter::READ),)+
            ];
            let mut registry = culprit_warehouse::evidence::stores::StoreRegistry::default();
            for provider in providers {
                registry.register(provider).expect("built-in store kinds are valid and unique");
            }
            registry
        }
    };
}

registered_stores! {
    Adx, "warehouse-adx", "store-adx", culprit_store_adx,
        culprit_store_adx::write::WriteOptions<culprit_blob_azure::AzureBlobConfig>;
    ClickHouse, "warehouse-clickhouse", "store-clickhouse", culprit_store_clickhouse,
        culprit_store_clickhouse::write::WriteOptions;
}

/// Install the read-only recovery providers selected by this host's Cargo features.
pub fn builtin_recovery_registry() -> culprit_warehouse::evidence::recovery::RecoveryRegistry {
    let providers: Vec<std::sync::Arc<dyn culprit_evidence::adapter_registration::EvidenceRecoveryProvider>> = vec![
        #[cfg(feature = "evidence-azure")]
        std::sync::Arc::new(culprit_blob_azure::READ),
        #[cfg(feature = "evidence-s3")]
        std::sync::Arc::new(culprit_blob_s3::READ),
    ];
    let mut registry = culprit_warehouse::evidence::recovery::RecoveryRegistry::default();
    for provider in providers {
        registry.register(provider).expect("built-in recovery kinds are valid and unique");
    }
    registry
}

/// Register the built-in credential profile providers enabled for this host composition.
pub fn builtin_credential_registry(
    aws_runner: Option<std::sync::Arc<dyn culprit_auth::CommandRunner>>,
) -> culprit_auth::CredentialProfileRegistry {
    #[allow(unused_mut)]
    let mut registry = culprit_auth::CredentialProfileRegistry::default();
    #[cfg(feature = "auth-azure")]
    registry
        .register(std::sync::Arc::new(culprit_auth_azure::AzureProfileProvider))
        .expect("built-in azure profile kind is valid and unique");
    #[cfg(feature = "auth-aws")]
    if let Some(runner) = aws_runner {
        registry
            .register(std::sync::Arc::new(culprit_auth_aws::AwsProfileProvider::new(runner)))
            .expect("built-in aws profile kind is valid and unique");
    }
    #[cfg(not(feature = "auth-aws"))]
    let _ = aws_runner;
    registry
}

#[cfg(test)]
mod tests {
    use super::{builtin_recovery_registry, builtin_store_registry};

    #[test]
    fn builtin_store_kinds_are_pinned_to_compiled_adapters() {
        let expected_readers: &[&str] = &[
            #[cfg(feature = "warehouse-adx")]
            "adx",
            #[cfg(feature = "warehouse-clickhouse")]
            "clickhouse",
        ];
        let registry = builtin_store_registry();
        assert_eq!(registry.kinds(), expected_readers);

        #[cfg(feature = "analytical-delivery")]
        {
            let expected_writers: &[&str] = &[
                #[cfg(feature = "store-adx")]
                "adx",
                #[cfg(feature = "store-clickhouse")]
                "clickhouse",
            ];
            let mut writers: Vec<&str> = super::WRITERS.iter().map(|provider| provider.name()).collect();
            writers.sort_unstable();
            assert_eq!(writers, expected_writers);
        }
    }

    #[test]
    fn builtin_recovery_kinds_are_pinned_to_compiled_adapters() {
        let expected_recovery: &[&str] = &[
            #[cfg(feature = "evidence-azure")]
            "azure-blob",
            #[cfg(feature = "evidence-s3")]
            "s3",
        ];
        let registry = builtin_recovery_registry();
        assert_eq!(registry.kinds(), expected_recovery);
    }
}

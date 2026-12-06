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

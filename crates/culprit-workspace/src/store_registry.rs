//! One roster supplies read registration, typed write configuration, and deployment selection.
macro_rules! registered_stores {
    ($consumer:ident) => {
        $consumer! {
            Adx, "warehouse-adx", "store-adx", culprit_store_adx,
                culprit_store_adx::write::WriteOptions<culprit_blob_azure::AzureBlobConfig>;
            ClickHouse, "warehouse-clickhouse", "store-clickhouse", culprit_store_clickhouse,
                culprit_store_clickhouse::write::WriteOptions;
        }
    };
}
pub(crate) use registered_stores;

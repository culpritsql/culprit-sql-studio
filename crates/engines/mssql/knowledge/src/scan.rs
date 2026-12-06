//! Settled native originals from the common scan shared by every selected Query Store population.
use crate::{
    catalog::{database_properties::DatabasePropertiesRead, indexes::MssqlIndexedViewCatalog, projection::CatalogRows},
    memory_failures::MemoryFailureSnapshot,
    native_failures::extended_events::MssqlExtendedEventsSnapshot,
    operations::storage::OperationalScan,
    plan_cache::PlanCacheUse,
    workload_advice::TuningAdvice,
};

pub struct MssqlScanOriginals {
    pub catalog: CatalogRows,
    pub indexed_views: Option<Box<MssqlIndexedViewCatalog>>,
    pub database_properties: Option<Box<DatabasePropertiesRead>>,
    pub storage: OperationalScan,
    pub memory_failures: Option<MemoryFailureSnapshot>,
    pub extended_events: Option<MssqlExtendedEventsSnapshot>,
    pub plan_cache: Option<PlanCacheUse>,
    pub tuning: Option<TuningAdvice>,
}

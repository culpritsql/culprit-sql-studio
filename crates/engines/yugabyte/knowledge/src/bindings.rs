//! Export this engine's public declarations without recursively taking ownership of their dependencies.

use ts_rs::{Config, TS};

#[test]
fn export_engine_declarations() {
    let Some(directory) = std::env::var_os("CULPRIT_YUGABYTE_KNOWLEDGE_EXPORT_DIR") else { return };
    let config = Config::from_env().with_out_dir(directory);
    crate::catalog_scan::DocdbTable::export(&config).unwrap();
    crate::catalog_scan::DocdbIndex::export(&config).unwrap();
    crate::retries::StatementRetryCounts::export(&config).unwrap();
    crate::statement_metrics::DocdbStatementMetrics::export(&config).unwrap();
    crate::evidence::MemoryLimit::export(&config).unwrap();
    crate::evidence::NodeResource::export(&config).unwrap();
    crate::evidence::NodeResources::export(&config).unwrap();
    crate::evidence::ProcessMemory::export(&config).unwrap();
    crate::evidence::QueryTermination::export(&config).unwrap();
    crate::evidence::TerminationHistory::export(&config).unwrap();
    crate::docdb::TerminationReason::export(&config).unwrap();
    crate::maintenance_progress::YsqlIndexBuildProgress::export(&config).unwrap();
    crate::maintenance_progress::YsqlMaintenanceProgressObservation::export(&config).unwrap();
    crate::storage_wait::YsqlStorageOperation::export(&config).unwrap();
    crate::storage_wait::YsqlStorageRequest::export(&config).unwrap();
    crate::evidence::YsqlTerminationObservation::export(&config).unwrap();
    crate::evidence::YugabyteFact::<()>::export(&config).unwrap();
}

//! Export this engine's public declarations without recursively taking ownership of their dependencies.

#[ts_rs::writer]
#[test]
fn export_engine_declarations() {
    use ts_rs::{Config, TS};

    let Some(directory) = std::env::var_os("CULPRIT_YUGABYTE_KNOWLEDGE_EXPORT_DIR") else { return };
    let config = Config::from_env().with_out_dir(directory);
    crate::own_reports::YugabyteReport::export(&config).unwrap();
    crate::own_reports::YugabyteReportKind::export(&config).unwrap();
    crate::diagnostic_incident::YugabyteDiagnosticIncident::export(&config).unwrap();
    crate::diagnostic_incident::YugabyteIncidentFamily::export(&config).unwrap();
    crate::catalog_scan::DocdbTable::export(&config).unwrap();
    crate::catalog_scan::DocdbIndex::export(&config).unwrap();
    crate::statement_metrics::DocdbStatementMetrics::export(&config).unwrap();
    crate::retries::StatementRetryCounts::export(&config).unwrap();
    crate::maintenance_progress::YsqlIndexBuildProgress::export(&config).unwrap();
    crate::maintenance_progress::YsqlMaintenanceProgressObservation::export(&config).unwrap();
    crate::evidence::YsqlTerminationObservation::export(&config).unwrap();
    crate::evidence::YugabyteFact::<()>::export(&config).unwrap();
    crate::capture_dataset::YugabyteCaptureDataset::export(&config).unwrap();
    crate::native_failures::YugabyteLogDeadlock::export(&config).unwrap();
    crate::own_conditions::YugabyteOriginalCondition::export(&config).unwrap();
    crate::node_work::NodeTrouble::export(&config).unwrap();
    crate::node_work::NodeWorkRequest::export(&config).unwrap();
    crate::node_work::NodeWorker::export(&config).unwrap();
    crate::node_work::NodeWork::export(&config).unwrap();
    crate::node_work::NodeWorkAnswer::export(&config).unwrap();
    crate::source_question::YugabyteQuestion::export(&config).unwrap();
    crate::source_question::YugabytePrerequisite::export(&config).unwrap();
    crate::source_question::YugabyteAnswer::export(&config).unwrap();
}

//! Export this engine's public declarations without recursively taking ownership of their dependencies.

#[ts_rs::writer]
#[test]
fn export_engine_declarations() {
    use culprit_protocol::declared_reads::test_support::contracts::Export;
    use ts_rs::{Config, TS, TypeVisitor};

    let Some(directory) = std::env::var_os("CULPRIT_YUGABYTE_KNOWLEDGE_EXPORT_DIR") else { return };
    let config = Config::from_env().with_out_dir(&directory);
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
    crate::node_work::NodeWorkAnswer::export(&config).unwrap();
    crate::source_question::YugabyteQuestion::export(&config).unwrap();
    crate::source_question::YugabytePrerequisite::export(&config).unwrap();
    crate::source_question::YugabyteAnswer::export(&config).unwrap();

    let mut rows = Export::of(env!("CARGO_CRATE_NAME"), &config);
    macro_rules! visit_rows {
        (
            poll { $($poll:tt)* }
            shared { $($shared:tt)* }
            own { $($own:ident = $own_read:ty => $own_fact:ident($own_row:ty);)* }
            asked { $($asked:ident = $asked_read:ty => $asked_fact:ident($asked_row:ty);)* }
        ) => { $(rows.visit::<$own_row>();)* $(rows.visit::<$asked_row>();)* };
    }
    crate::reads::every_read! { visit_rows }
    rows.finish(directory.as_ref());
}

//! What a person reads in the reports that only SQL Server has, for every recorded case.
use crate::capture_fixtures::own_reports;
use culprit_check_kit::own_reports::OwnReport;
use culprit_core::EngineReport;

mod backup_history;
mod cdc;
mod change_feed;
mod columnstore_rowgroups;
mod counter_ratios;
mod database_properties;
mod full_text_populations;
mod index_configuration;
mod indexed_views;
mod instance_resources;
mod performance_counters;
mod storage;
mod table_full_text;
mod table_memory;
mod table_temporal;

/// The text of the report of one capture.
fn text(report: EngineReport) -> String {
    report.text().only().unwrap()
}

//! Bind the family’s maintenance commands and the native index-build wait to the shared report.

use culprit_postgres_knowledge::{
    family::maintenance_command::MaintenanceCommand, maintenance_progress::PostgresIndexBuildWait,
};
use culprit_protocol::reports::maintenance_progress_report as report;

pub type MaintenanceProgressEntry = report::MaintenanceProgressEntry<MaintenanceCommand, PostgresIndexBuildWait>;
pub type MaintenanceProgressReport = report::MaintenanceProgressReport<MaintenanceCommand, PostgresIndexBuildWait>;

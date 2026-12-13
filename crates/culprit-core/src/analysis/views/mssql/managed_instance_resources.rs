//! Admit the concrete source and its original receipts before SQL Server interprets the history.

use culprit_mssql::resources::managed_instance::MssqlManagedInstanceResourceSample;

use crate::telemetry::*;
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::managed_instance::report;
use culprit_mssql_portable::reports::managed_instance::ManagedInstanceResourceReport;

pub struct ManagedInstanceResourceEvidence<'a> {
    pub source: &'a CollectionDescription,
    pub observations: &'a [MssqlManagedInstanceResourceSample],
    pub read_complete: bool,
}

pub fn explain(evidence: ManagedInstanceResourceEvidence<'_>) -> Result<ManagedInstanceResourceReport> {
    let history = evidence.source.managed_instance_history()?;
    report::explain(history, evidence.observations, evidence.read_complete)
}

pub fn explain_captured(read: &CapturedManagedInstanceResourceRead) -> Result<ManagedInstanceResourceReport> {
    if !read.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    report::explain(read.description.managed_instance_history()?, &read.observations, read.read_complete)
}

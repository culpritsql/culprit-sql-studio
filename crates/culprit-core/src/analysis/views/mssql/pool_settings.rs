//! Bind original six-field pool Settings observations to the owner's pure interpreter.
use crate::telemetry::*;
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::pool::settings::report::PoolSettingsReport;
use culprit_mssql::resources::pool::settings::{PoolSettingsRows, report as owner};
use culprit_protocol::settings::SettingObservation;

pub struct PoolSettingsEvidence<'a> {
    pub source: &'a CollectionDescription,
    pub observations: &'a [&'a SettingObservation],
    pub read_complete: bool,
}

pub fn explain(evidence: PoolSettingsEvidence<'_>) -> Result<PoolSettingsReport> {
    let rows = validate_mssql_pool_settings_read(
        evidence.source,
        evidence.observations.iter().copied(),
        evidence.read_complete,
    )?;
    report(evidence.source, rows)
}

pub fn explain_captured(read: &CapturedPoolSettingsRead) -> Result<PoolSettingsReport> {
    report(&read.description, read.verified_rows()?)
}

fn report(description: &CollectionDescription, rows: PoolSettingsRows<'_>) -> Result<PoolSettingsReport> {
    let native = description.observation.snapshot().ok_or_else(|| locate_error!(owner::invalid()))?;
    let source = native.sources.first().ok_or_else(|| locate_error!(owner::invalid()))?;
    owner::explain_read(description.target.clone(), description.snapshot_read_context()?, source.clone(), rows)
}

#[cfg(test)]
mod tests;

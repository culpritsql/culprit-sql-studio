//! Bind original six-field pool Settings observations to the owner's pure interpreter.
use crate::telemetry::*;
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::pool::settings::report::PoolSettingsReport;
use culprit_mssql::resources::pool::settings::report::{self as owner, PoolSettingInput};

// bridge(core-cut): removed by the Core re-export sweep
pub use owner::unavailable;

pub struct PoolSettingsEvidence<'a> {
    pub source: &'a CollectionDescription,
    pub observations: &'a [&'a SettingObservation],
    pub read_complete: bool,
}

pub fn explain(evidence: PoolSettingsEvidence<'_>) -> Result<PoolSettingsReport> {
    let membership = validate_mssql_pool_settings_read(evidence.source, evidence.observations, evidence.read_complete)?;
    let native = evidence.source.observation.snapshot().ok_or_else(|| locate_error!(owner::invalid()))?;
    let source = native.sources.first().ok_or_else(|| locate_error!(owner::invalid()))?;
    let context = evidence.source.snapshot_read_context()?;
    let rows = evidence
        .observations
        .iter()
        .map(|row| PoolSettingInput { name: row.name.as_str(), value: row.value.as_deref(), unit: row.unit.as_deref() })
        .collect::<Vec<_>>();
    owner::explain_read(
        evidence.source.target.clone(),
        context,
        source.clone(),
        membership,
        &rows,
        evidence.read_complete,
    )
}

pub fn explain_captured(read: &CapturedPoolSettingsRead) -> Result<PoolSettingsReport> {
    if !read.is_valid() {
        return Err(locate_error!(owner::invalid()));
    }
    explain(PoolSettingsEvidence {
        source: &read.description,
        observations: &read.observations.iter().collect::<Vec<_>>(),
        read_complete: read.read_complete,
    })
}

#[cfg(test)]
mod tests;

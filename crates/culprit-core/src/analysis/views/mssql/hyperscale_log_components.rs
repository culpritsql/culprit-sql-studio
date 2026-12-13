//! A pure explanation of native per-component reports, independent of waits, throughput and statement causes.
use crate::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::hyperscale_log_components::HyperscaleLogComponentReport;

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<HyperscaleLogComponentReport>> {
    let Some(read) = crate::facts::mssql::hyperscale_log_components(snapshot) else { return Ok(None) };
    if !read.is_valid() || !snapshot.matches_captured_database(&read.description.target) {
        return Err(locate_error!(invalid()));
    }
    explain_captured(read).map(Some)
}
pub fn explain_captured(read: &CapturedOperationalRead) -> Result<HyperscaleLogComponentReport> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    explain_original(&read.description, read.observations.iter(), read.read_complete)
}

pub(crate) fn explain_original<'a>(
    description: &'a CollectionDescription,
    observations: impl IntoIterator<Item = &'a crate::Observation>,
    read_complete: bool,
) -> Result<HyperscaleLogComponentReport> {
    let native = component_read(description, observations, read_complete)?;
    culprit_mssql::resources::hyperscale_log_components::explain(&native)
}

pub fn explain(read: &HyperscaleLogComponentRead) -> Result<HyperscaleLogComponentReport> {
    culprit_mssql::resources::hyperscale_log_components::explain(&read.native()?)
}

fn invalid() -> culprit_model::error::Error {
    culprit_mssql::resources::hyperscale_log_components::invalid_read()
}

#[cfg(test)]
mod tests;

//! A pure explanation of native per-component reports, independent of waits, throughput and statement causes.
use crate::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_model::{GenericSection, Result, locate_error};
use culprit_mssql::resources::hyperscale_log_components;

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<GenericSection>> {
    let Some(read) = crate::facts::mssql::hyperscale_log_components(snapshot) else { return Ok(None) };
    if !read.is_valid() || !snapshot.matches_captured_database(&read.description.target) {
        return Err(locate_error!(hyperscale_log_components::invalid_read()));
    }
    explain_original(&read.description, &read.observations, read.read_complete).map(Some)
}

pub fn explain_captured(read: &CapturedOperationalRead) -> Result<GenericSection> {
    if !read.is_valid() {
        return Err(locate_error!(hyperscale_log_components::invalid_read()));
    }
    explain_original(&read.description, &read.observations, read.read_complete)
}

pub(crate) fn explain_original<'a>(
    description: &'a CollectionDescription,
    observations: impl IntoIterator<Item = &'a crate::Observation>,
    read_complete: bool,
) -> Result<GenericSection> {
    hyperscale_log_components::explain(&component_read(description, observations, read_complete)?)
}

pub fn explain(read: &HyperscaleLogComponentRead) -> Result<GenericSection> {
    hyperscale_log_components::explain(&read.native()?)
}

#[cfg(test)]
mod tests;

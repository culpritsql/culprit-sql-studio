//! A pure explanation of native per-component reports, independent of waits, throughput and statement causes.
use crate::SnapshotDraft as Snapshot;
use culprit_model::{GenericSection, Result, locate_error};
use culprit_mssql::resources::hyperscale_log_components;
use culprit_mssql_portable::capture::LabelledSection;

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<GenericSection>> {
    let Some(read) = crate::facts::mssql::hyperscale_log_components(snapshot) else { return Ok(None) };
    if !snapshot.matches_captured_database(&read.description.target) {
        return Err(locate_error!(hyperscale_log_components::invalid_read()));
    }
    super::labelled::explain_captured(LabelledSection::HyperscaleLogComponents, read).map(Some)
}

#[cfg(test)]
mod tests;

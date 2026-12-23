//! Bind original six-field pool Settings observations to the owner's pure interpreter.
use crate::telemetry::*;
use culprit_model::{GenericSection, Result, SourceOutcome, SourceState, locate_error};
use culprit_mssql::resources::pool::settings::{PoolSettingsRows, report as owner};
use culprit_protocol::settings::SettingObservation;

pub struct PoolSettingsEvidence<'a> {
    pub source: &'a CollectionDescription,
    pub observations: &'a [&'a SettingObservation],
    pub read_complete: bool,
}

pub fn explain(evidence: PoolSettingsEvidence<'_>) -> Result<GenericSection> {
    let rows = validate_mssql_pool_settings_read(
        evidence.source,
        evidence.observations.iter().copied(),
        evidence.read_complete,
    )?;
    report(evidence.source, rows)
}

/// A current scan supplies no replacement membership or values for an original that was saved on its own.
pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Option<GenericSection>> {
    match crate::facts::mssql::pool_settings(snapshot) {
        None => Ok(None),
        Some(RecordedPoolSettingsRead::Captured { read }) => explain_captured(read).map(Some),
        Some(RecordedPoolSettingsRead::Unavailable { reason }) => {
            let outcome = SourceOutcome {
                source: owner::SECTION.source_id(),
                state: SourceState::Unavailable,
                reason: Some(reason.clone().into()),
            };
            Ok(Some(owner::SECTION.without_read(snapshot.section_origin()?, &outcome)))
        }
    }
}

pub fn explain_captured(read: &CapturedPoolSettingsRead) -> Result<GenericSection> {
    report(&read.description, read.verified_rows()?)
}

fn report(description: &CollectionDescription, rows: PoolSettingsRows<'_>) -> Result<GenericSection> {
    let native = description.observation.snapshot().ok_or_else(|| locate_error!(owner::invalid()))?;
    let source = native.sources.first().ok_or_else(|| locate_error!(owner::invalid()))?;
    owner::explain_read(&description.snapshot_read_context()?, source, rows)
}

#[cfg(test)]
mod tests;

//! Bind original six-field pool Settings observations to the owner's pure interpreter.
use crate::telemetry::RecordedPoolSettingsRead;
use culprit_model::{GenericSection, Result, SourceOutcome, SourceState};
use culprit_mssql::resources::pool::settings::report as owner;
use culprit_mssql_portable::capture::LabelledSection;

/// A current scan supplies no replacement membership or values for an original that was saved on its own.
pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Option<GenericSection>> {
    match crate::facts::mssql::pool_settings(snapshot) {
        None => Ok(None),
        Some(RecordedPoolSettingsRead::Captured { read }) => {
            super::labelled::explain_captured(LabelledSection::PoolSettings, read).map(Some)
        }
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

#[cfg(test)]
mod tests;

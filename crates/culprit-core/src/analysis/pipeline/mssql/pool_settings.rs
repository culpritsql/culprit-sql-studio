//! A current scan supplies no replacement pool membership or values for an independently saved original.
use crate::{SnapshotDraft as Snapshot, telemetry::RecordedPoolSettingsRead};
use culprit_mssql::resources::pool::settings::report::PoolSettingsReport;
pub(crate) fn explain(snapshot: &Snapshot) -> Option<Box<PoolSettingsReport>> {
    let original = crate::facts::mssql::pool_settings(snapshot)?;
    Some(Box::new(match original {
        RecordedPoolSettingsRead::Captured { read } => crate::analysis::pool_settings::explain_captured(read)
            .unwrap_or_else(|_| {
                crate::analysis::pool_settings::unavailable(&culprit_model::message!("view.pool_settings.invalid"))
            }),
        RecordedPoolSettingsRead::Unavailable { reason } => crate::analysis::pool_settings::unavailable(reason),
    }))
}

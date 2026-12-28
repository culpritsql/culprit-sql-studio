//! Attach pool settings to the database or pool from its original membership observation.

use culprit_mssql::resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE;

use super::capture_binding::CaptureBinding;
use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::resources::pool::settings::PoolSettingsFrame;
use culprit_mssql::resources::reads::history::pool::settings::capture::PoolSettingsRequest;
use culprit_protocol::SourcePartition;

impl CaptureBinding for PoolSettingsRequest {
    type Frame = PoolSettingsFrame;
    const ENVELOPE_BYTES: Option<usize> = Some(super::STATE_RECORD_ENVELOPE_BYTES);

    fn admit(request: &CollectionRequest) -> Result<Self> {
        if request.selection != super::resource_pool_settings_selection() {
            return Err(culprit_mssql::row::invalid_data());
        }
        Ok(Self)
    }

    fn bind(frame: PoolSettingsFrame, _: &CollectionRequest) -> Result<FrozenObservation> {
        bind_frame(frame)
    }
}

fn bind_frame(frame: PoolSettingsFrame) -> Result<FrozenObservation> {
    let records = frame.values.into_iter().map(|value| TelemetryRecord::Setting(value.into())).collect::<Vec<_>>();
    let snapshot = StateSnapshotDescription::of_rows(
        SnapshotDataset::Settings,
        [frame.window.observed_from.into_string(), frame.window.observed_until.into_string()],
        records.len(),
        vec![frame.coverage],
    )?;
    if !frame.membership.matches_target(&frame.target) || !frame.membership.matches_snapshot(&snapshot) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(FrozenObservation {
        records,
        description: CollectionDescription::of_read(
            frame.target,
            SourcePartition::Target,
            MSSQL_POOL_SETTINGS_SOURCE,
            SourceObservation::engine_snapshot(
                snapshot,
                super::MssqlFact::MssqlPoolSettingsScope { membership: Box::new(frame.membership) },
            ),
        ),
    })
}

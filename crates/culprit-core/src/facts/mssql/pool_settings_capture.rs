//! Attach pool settings to the database or pool from its original membership observation.

use culprit_mssql::resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE;

use super::capture_binding::CaptureBinding;
use crate::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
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
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Settings,
        observed_from: frame.window.observed_from.into_string(),
        observed_until: frame.window.observed_until.into_string(),
        sources: vec![frame.coverage],
        records: records.len().try_into().map_err(|_| culprit_mssql::row::invalid_data())?,
    };
    if !frame.membership.matches_target(&frame.target) || !frame.membership.matches_snapshot(&snapshot) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(FrozenObservation {
        records,
        description: CollectionDescription {
            target: frame.target,
            partition: SourcePartition::Target,
            source: MSSQL_POOL_SETTINGS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::engine_snapshot(
                snapshot,
                super::MssqlFact::MssqlPoolSettingsScope { membership: Box::new(frame.membership) },
            ),
        },
    })
}

//! Attach pool settings to the database or pool from its original membership observation.

use culprit_mssql::resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE;

use crate::{
    read_adapter::{FrozenBinding, FrozenObservation},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::resources::pool::settings::{PoolSettingsFrame, bounded_budget};
use culprit_protocol::SourcePartition;

pub fn prepare_pool_settings_capture(request: &CollectionRequest) -> Result<FrozenBinding<PoolSettingsFrame>> {
    request.validate()?;
    if request.selection != super::resource_pool_settings_selection() {
        return Err(culprit_mssql::row::invalid_data());
    }
    let request = CollectionRequest { budget: bounded_budget(&request.budget), ..request.clone() };
    Ok(FrozenBinding::with_envelope_bytes(request, super::STATE_RECORD_ENVELOPE_BYTES, |frame, _| bind_frame(frame)))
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

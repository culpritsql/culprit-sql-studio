//! Scope ordinary catalog values to their native database, attaching acquisition evidence only when observed.

use super::capture_binding::{CaptureBinding, require_snapshot};
use crate::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::catalog::reads::settings::capture::SettingsRequest;
use culprit_mssql::catalog::settings::{LocalSettingsFormat, SETTINGS_CAPTURE_SOURCE, SettingsFrame};

impl CaptureBinding for SettingsRequest {
    type Frame = SettingsFrame;
    const ENVELOPE_BYTES: Option<usize> = Some(super::STATE_RECORD_ENVELOPE_BYTES);

    fn admit(request: &CollectionRequest) -> Result<Self> {
        request.subject.require_database()?;
        require_snapshot(request, SnapshotDataset::Settings)?;
        Ok(Self)
    }

    fn bind(frame: SettingsFrame, _: &CollectionRequest) -> Result<FrozenObservation> {
        bind_frame(frame)
    }
}

fn bind_frame(frame: SettingsFrame) -> Result<FrozenObservation> {
    let records = frame.values.into_iter().map(|value| TelemetryRecord::Setting(value.into())).collect::<Vec<_>>();
    let context = frame.context;
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Settings,
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        sources: frame.coverage,
        records: records.len().try_into().map_err(|_| culprit_mssql::row::invalid_data())?,
    };
    let target = context.target.clone();
    let partition = context.partition.clone();
    let observation = match frame.version {
        Some(version) => {
            let format = match version.format() {
                LocalSettingsFormat::ManagedInstance => NativeSettingsFormat::AzureSqlManagedInstanceSettings,
                LocalSettingsFormat::Server => NativeSettingsFormat::MssqlSettings,
            };
            SourceObservation::snapshot_acquisition(
                snapshot,
                Box::new(context),
                Some(NativeSettingsContext { format, version: version.version_string() }),
            )
        }
        None => SourceObservation::plain_snapshot(snapshot),
    };
    Ok(FrozenObservation {
        records,
        description: CollectionDescription {
            target,
            partition,
            source: SETTINGS_CAPTURE_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation,
        },
    })
}

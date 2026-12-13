//! Scope ordinary catalog values to their native database, attaching acquisition evidence only when observed.

use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::catalog::settings::{LocalSettingsFormat, SETTINGS_CAPTURE_SOURCE, SettingsFrame, bounded_budget};

pub fn bind_settings_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = SettingsFrame, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<FrozenSource<BoundFrozenReader<SettingsFrame, W>>> {
    request.validate()?;
    request.subject.require_database()?;
    if request.selection != CollectionSelection::plain_snapshot(SnapshotDataset::Settings) {
        return Err(culprit_mssql::row::invalid_data());
    }
    let request = CollectionRequest { budget: bounded_budget(&request.budget), ..request.clone() };
    FrozenSource::with_envelope(
        BoundFrozenReader::new(reader, |frame, _| bind_frame(frame), work),
        &request,
        super::STATE_RECORD_ENVELOPE,
    )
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

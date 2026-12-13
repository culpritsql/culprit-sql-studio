//! The closed source roster defines the population for each retained stream.
use super::{CollectionDescription, TelemetryRecord};
use culprit_model::{Result, error_detail::CollectionStop};
use culprit_protocol::{
    TelemetryStream,
    captured_snapshot::{CapturedSource, CapturedStreamRows},
};

impl CapturedSource for CollectionDescription {
    type Record = TelemetryRecord;

    fn selected_streams(&self) -> Result<&[TelemetryStream]> {
        self.partition_is_consistent()
            .then(|| self.observation.collection().streams())
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    fn snapshot_population(&self) -> Result<CapturedStreamRows> {
        if let Some(rows) = self.resource_sample_records() {
            return Ok(CapturedStreamRows { stream: TelemetryStream::ResourceSamples, rows });
        }
        let snapshot = self
            .observation
            .snapshot()
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        let [stream] = snapshot.dataset.streams() else {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        };
        Ok(CapturedStreamRows { stream: *stream, rows: snapshot.records })
    }
}

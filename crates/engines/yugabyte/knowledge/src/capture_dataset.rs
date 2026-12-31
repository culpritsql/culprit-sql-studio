//! What only YugabyteDB's captures hold.
use crate::evidence::YugabyteFact;
use culprit_model::Result;
use culprit_protocol::{
    CollectionStop, CollectionSubject, RetainedPointFamily, TelemetryStream,
    own_datasets::{OwnDatasets, ReadHeader},
    source_observation::CollectionSource,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[ts(rename = "YugabyteDataset")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum YugabyteCaptureDataset {
    /// Who worked on one node while something went wrong there.
    NodeWork,
}

impl<Read> OwnDatasets for YugabyteFact<Read> {
    fn streams(_: YugabyteCaptureDataset) -> &'static [TelemetryStream] {
        &[TelemetryStream::OperationalSamples]
    }

    /// It's read only for an incident.
    fn validate_plain_subject(_: YugabyteCaptureDataset, _: &CollectionSubject) -> Result<()> {
        Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    fn permits_plain_capture(_: YugabyteCaptureDataset) -> bool {
        false
    }

    fn retained_point_family(_: YugabyteCaptureDataset) -> Option<RetainedPointFamily> {
        None
    }

    fn repeats_every(_: YugabyteCaptureDataset) -> Option<u32> {
        None
    }

    fn admits_incident_original(_: YugabyteCaptureDataset) -> bool {
        false
    }

    fn names_spilled_statements(_: YugabyteCaptureDataset) -> bool {
        false
    }

    fn holds_cached_statements(_: YugabyteCaptureDataset) -> bool {
        false
    }

    /// The answer records its question. A capture that recorded nothing has no place.
    fn place_fits<Host: From<YugabyteCaptureDataset> + PartialEq>(
        _: YugabyteCaptureDataset,
        _: &impl CollectionSource,
        read: ReadHeader<'_, Host>,
    ) -> Option<bool> {
        read.is_bare.then_some(false)
    }
}

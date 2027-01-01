//! What only YugabyteDB's captures hold.
use crate::{evidence::YugabyteFact, reads::every_read};
use culprit_model::Result;
use culprit_protocol::{
    CollectionStop, CollectionSubject, RetainedPointFamily, TelemetryStream,
    own_datasets::{OwnDatasets, ReadHeader},
    source_observation::CollectionSource,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

macro_rules! declare_datasets {
    (
        poll { $($poll:tt)* }
        shared { $($shared:tt)* }
        own { $($own:ident = $own_read:ty => $own_fact:ident($own_row:ty);)* }
        asked { $($asked:ident = $asked_read:ty => $asked_fact:ident($asked_row:ty);)* }
    ) => {
        /// The datasets that only YugabyteDB has, from the table of its reads.
        #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
        #[serde(rename_all = "kebab-case")]
        #[ts(rename = "YugabyteDataset")]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
        pub enum YugabyteCaptureDataset { $($own,)* $($asked,)* }
    };
}
every_read! { declare_datasets }

impl<Read> OwnDatasets for YugabyteFact<Read> {
    fn streams(_: YugabyteCaptureDataset) -> &'static [TelemetryStream] {
        &[TelemetryStream::OperationalSamples]
    }

    /// An answer is read only for an incident.
    fn validate_plain_subject(dataset: YugabyteCaptureDataset, subject: &CollectionSubject) -> Result<()> {
        if dataset.answers_a_question() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        subject.require_database()
    }

    fn permits_plain_capture(dataset: YugabyteCaptureDataset) -> bool {
        !dataset.answers_a_question()
    }

    fn retained_point_family(_: YugabyteCaptureDataset) -> Option<RetainedPointFamily> {
        None
    }

    fn repeats_every(dataset: YugabyteCaptureDataset) -> Option<u32> {
        dataset.read().declared.repeats.seconds()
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

    /// The answer records its question, so one that recorded nothing has no place. A list records the node that it asked, and
    /// the host's own rules look at that.
    fn place_fits<Host: From<YugabyteCaptureDataset> + PartialEq>(
        dataset: YugabyteCaptureDataset,
        _: &impl CollectionSource,
        read: ReadHeader<'_, Host>,
    ) -> Option<bool> {
        (dataset.answers_a_question() && read.is_bare).then_some(false)
    }
}

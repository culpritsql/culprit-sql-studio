//! What a scan without a server does with a saved capture of the trial engine: it has none beside its settings.

use crate::facts::SeventhFact;
use culprit_protocol::{
    DatasetFields,
    saved_scan::{SavedScans, SavedSource, ScanAnswer, ScanUse, ServerRead},
};
use std::convert::Infallible;

impl<Source: 'static, Row: 'static> SavedScans<Source, Row> for SeventhFact {
    type Recorded = Infallible;

    fn use_in_scan(source: SavedSource<Infallible>) -> ScanAnswer<Self, Source, Row> {
        match source {
            SavedSource::Snapshot(DatasetFields::Settings) => ScanUse::Shared,
            _ => ScanUse::NotCollected,
        }
    }

    fn read_of_a_server(_: SavedSource<Infallible>) -> Option<ServerRead<Self, Source, Row>> {
        None
    }
}

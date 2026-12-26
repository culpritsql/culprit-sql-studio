//! What a scan without a server does with a saved capture of the trial engine: it has none beside its settings.

use crate::facts::SeventhFact;
use culprit_model::{Capability, Source as DeclaredSource};
use culprit_protocol::{
    DatasetFields,
    saved_scan::{
        CaptureSubject, OnlyLive, RowsBySource, SavedIndexReads, SavedScans, SavedSource, ScanAnswer, ScanUse,
    },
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

    fn use_for_a_server(_: SavedSource<Infallible>) -> Option<ScanAnswer<Self, Source, Row>> {
        None
    }

    fn supplies(_: SavedSource<Infallible>) -> &'static [DeclaredSource] {
        &[]
    }

    fn only_live(_: Capability) -> Option<OnlyLive> {
        None
    }

    fn index_reads() -> Option<SavedIndexReads> {
        None
    }

    fn rows(_: SavedSource<Infallible>, _: CaptureSubject) -> RowsBySource {
        RowsBySource::new()
    }
}

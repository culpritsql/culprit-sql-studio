//! Reads that no form fits. Each of them has a capture of its own, and the host and the scripts of the tests name it.
use super::DeclaredRecipe;
use crate::{
    capture_recipes::{Reader, Selects},
    dataset::{DatabaseAnalysis, DatasetFacts, LocalResourceRead, PlainSubject, Unscoped},
};
use culprit_protocol::{TelemetryStream, saved_scan::ScanUse};
use std::marker::PhantomData;

pub trait OwnRead: DeclaredRecipe {
    /// What a request names to get it.
    const SELECTS: Selects;
    /// The sources whose coverage it reports.
    const SOURCES: &'static [&'static str];
    /// The capture that the host opens.
    const READER: Reader;
    /// Whom a request may name that asks no question about somebody's work. `Any` leaves it to the subjects of the recipe
    /// and to the dataset of the read.
    const PLAIN_SUBJECT: PlainSubject;
}

/// A read that alone fills a dataset, so it says what a form would have said about its captures.
pub trait FillsDataset: OwnRead {
    const CAPTURES: Captures<Self>;
}

/// What the collection path and the checks have to know about the captures of a read.
pub struct Captures<Read> {
    pub of: CapturesOf<Read>,
    /// The first stream carries the counted rows.
    pub streams: &'static [TelemetryStream],
    /// Whom a request may name that says no more than the dataset.
    pub plain_subject: PlainSubject,
    /// Whether a capture is complete that recorded no request, no question and no scope.
    pub complete_without_scope: bool,
    /// What such a capture has to prove instead.
    pub unscoped: Unscoped,
    /// Which process may answer for a database, so that the capture names both.
    pub answered_by: Option<LocalResourceRead>,
    /// What the checks do with its rows.
    pub read_by: ScanUse<DatabaseAnalysis>,
}

/// It knows its read, so nobody takes what another read says about its captures.
pub struct CapturesOf<Read>(PhantomData<fn() -> Read>);

impl<Read> CapturesOf<Read> {
    pub const THIS: Self = Self(PhantomData);
}

impl<Read> Captures<Read> {
    pub(super) fn facts(self) -> DatasetFacts {
        let Self { of: _, streams, plain_subject, complete_without_scope, unscoped, answered_by, read_by } = self;
        DatasetFacts { streams, plain_subject, complete_without_scope, unscoped, answered_by, read_by }
    }
}

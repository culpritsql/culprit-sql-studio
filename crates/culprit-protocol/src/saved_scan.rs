//! What a saved capture says about a database, for a scan that runs without a server.
//!
//! The host checks the capture against its receipt and its owner, and lends its rows. The engine reads them. It returns
//! one value for each place in the scan, and the host alone writes there.

use crate::{
    DatasetFields,
    wait_semantics::{WaitCounterObservation, counters::WaitCounterRead},
};
use culprit_model::{
    Result, SourceOutcome,
    finding::FindingCause,
    posture::UpkeepReading,
    resources::{OpenTransaction, SpaceUsage},
    waits::NamedWait,
};

/// One saved capture whose rows were checked together.
pub struct SavedCapture<'a, Own, Source, Row> {
    pub source: &'a Source,
    /// What the engine recorded about the read itself.
    pub scope: Option<&'a Own>,
    /// Each row, with its position in the capture.
    pub rows: Vec<(usize, &'a Row)>,
    pub complete: bool,
}

impl<'a, Own, Source, Row> SavedCapture<'a, Own, Source, Row> {
    pub fn rows(&self) -> impl Iterator<Item = &'a Row> {
        self.rows.iter().map(|&(_, row)| row)
    }
}

/// How the sources of a capture stand in the scan.
pub enum ScanSources {
    /// As the capture itself says.
    AsRead,
    /// As the engine explains them. A source that it leaves out keeps the state that the scan already has for it.
    Explained(Vec<SourceOutcome>),
}

/// What one capture adds to a scan. Each field is one place there.
pub struct ScanParts<Own, Recorded> {
    pub sources: ScanSources,
    pub oldest_transaction: Option<OpenTransaction>,
    /// `None` means that the capture didn't read them. An empty list means that it found none.
    pub spaces: Option<Vec<SpaceUsage>>,
    pub upkeep: Option<UpkeepReading>,
    pub facts: Vec<Own>,
    /// What the engine records once for a whole scan.
    pub recorded: Option<Recorded>,
    pub measured: Vec<MeasuredRow>,
}

/// The row that a finding with this cause rests on, by its position in the capture.
pub type MeasuredRow = (FindingCause, usize);

impl<Own, Recorded> ScanParts<Own, Recorded> {
    pub fn new(sources: ScanSources) -> Self {
        Self {
            sources,
            oldest_transaction: None,
            spaces: None,
            upkeep: None,
            facts: Vec::new(),
            recorded: None,
            measured: Vec::new(),
        }
    }
}

/// What the wait counters of a capture say about the database.
pub struct DatabaseWaits {
    pub waits: Vec<NamedWait>,
    pub measured: Vec<MeasuredRow>,
}

type ReadRows<Own, Source, Row, Recorded> = fn(&SavedCapture<'_, Own, Source, Row>) -> Result<ScanParts<Own, Recorded>>;

pub enum ScanRead<Own, Source, Row, Recorded> {
    Rows(ReadRows<Own, Source, Row, Recorded>),
    /// The host keeps the checked counters. The rows are in the order of the capture.
    Waits(fn(&WaitCounterRead<'_>, &[&WaitCounterObservation]) -> Result<DatabaseWaits>),
}

/// An engine's facts, and which saved captures of them say something for a scan.
pub trait SavedScans<Source, Row>: Sized + 'static {
    type Dataset;
    type Recorded;
    /// `None` means that no check reads such a capture on its own.
    fn read_for_scan(dataset: DatasetFields<Self::Dataset>) -> Option<ScanRead<Self, Source, Row, Self::Recorded>>;
}

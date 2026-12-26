//! One engine's facts in the host's scan.
//!
//! A scan has one place for each kind of whole read. Before the host lends or writes one, it checks whose fact it is,
//! which read it came from, and that nothing else is in its place. The engine only says which place it means.

use crate::{
    capture_history::{RecordedRead, SavedCapture},
    own_rows::HostRow,
};
use culprit_model::{MeasurementScope, Result};

/// Where a scan keeps one whole read of an engine.
pub enum Place<'a, Own> {
    /// What the server's own scheduler runs. A scan has one such list, whichever engine it is of.
    Jobs,
    /// The failures in the server's own log. A scan has one such list, whichever engine it is of.
    Failures,
    /// A place that only this engine knows, by the fact that belongs there.
    Own(&'a dyn Fn(&Own) -> bool),
}

/// The host's scan. With its row, an engine names its fact from the scan alone.
pub trait HostScan {
    type Row: HostRow;
}

/// The host's scan, as it lends one engine's facts.
pub trait ScanFacts<Own> {
    /// All facts of this engine, in the order of the scan.
    fn facts<'a>(&'a self) -> impl Iterator<Item = &'a Own>
    where
        Own: 'a;
    /// `None` if the place is empty. Two facts for one place are refused, and so is one that claims another read.
    fn place(&self, place: Place<'_, Own>) -> Result<Option<&Own>>;
    fn place_mut(&mut self, place: Place<'_, Own>) -> Result<Option<&mut Own>>;
    /// Put a fact in its place instead of an earlier one. `None` empties the place.
    fn fill(&mut self, place: Place<'_, Own>, fact: Option<Own>) -> Result<()>;
    /// For a kind of fact that a scan can have several of.
    fn add(&mut self, source: &str, scope: MeasurementScope, fact: Own);
    fn remove(&mut self, unwanted: &dyn Fn(&Own) -> bool);
}

/// A kind of saved read that a scan can have several of: where it is read from, and the fact that holds it.
pub struct SavedReads<Own, Read> {
    pub source: &'static str,
    pub scope: MeasurementScope,
    pub lend: fn(&Own) -> Option<&RecordedRead<Read>>,
    pub hold: fn(RecordedRead<Read>) -> Own,
}

impl<Own, Read: SavedCapture> SavedReads<Own, Read> {
    pub fn iter<'a, Scan: ScanFacts<Own>>(
        &self,
        scan: &'a Scan,
    ) -> impl Iterator<Item = &'a RecordedRead<Read>> + use<'a, Own, Read, Scan>
    where
        Own: 'a,
        Read: 'a,
    {
        scan.facts().filter_map(self.lend)
    }

    /// Only a new, admitted original may change the scan. All prior rows keep their position.
    pub fn append<Scan: ScanFacts<Own>>(&self, scan: &mut Scan, read: Box<Read>) -> Result<()> {
        if let Some(record) = RecordedRead::prepare_append(self.iter(scan), read)? {
            scan.add(self.source, self.scope, (self.hold)(record));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

//! One engine's facts in the host's scan.
//!
//! A scan has one place for each kind of whole read. Before the host lends or writes one, it checks whose fact it is,
//! which read it came from, and that nothing else is in its place. The engine only says which place it means.

use crate::{
    CollectionTarget,
    capture_history::{RecordedRead, SavedCapture},
    own_rows::HostSource,
};
use culprit_model::{
    MeasurementScope, Result,
    catalog::{IndexStat, TableStat},
    identity::{NativePlanIdentity, NativeQueryIdentity},
    native_counters::NativeCounterSet,
    resources::SpaceUsage,
};

/// Where a scan keeps one whole read of an engine.
pub enum Place<'a, Own> {
    /// What the server's own scheduler runs. A scan has one such list, whichever engine it is of.
    Jobs,
    /// The failures in the server's own log. A scan has one such list, whichever engine it is of.
    Failures,
    /// A place that only this engine knows, by the fact that belongs there.
    Own(&'a dyn Fn(&Own) -> bool),
}

/// The host's scan. With the capture that its saved reads hold, an engine names its fact from the scan alone.
pub trait HostScan {
    type Source: HostSource;
}

/// The rows that the host saves, in a scan as in a capture.
pub type RowOf<Scan> = <<Scan as HostScan>::Source as HostSource>::Row;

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

/// What a scan measured for any engine. A report of one engine can need it beside its own facts.
pub trait ScanMeasures {
    fn counters(&self) -> &[NativeCounterSet];
    fn spaces(&self) -> impl Iterator<Item = &SpaceUsage>;
}

/// The database that a scan is about.
pub trait ScanSubject {
    /// Whether a saved read asked this database, by the identity that the server itself gave it.
    fn is_about(&self, target: &CollectionTarget) -> bool;
}

/// A scan that can take in a whole saved capture. Its engine looks first whether the capture belongs there.
pub trait TakesReads<Own>: ScanFacts<Own> + ScanMeasures + ScanSubject {}

impl<Own, Scan: ScanFacts<Own> + ScanMeasures + ScanSubject> TakesReads<Own> for Scan {}

/// The tables and indexes of a scan, each with what one engine keeps on it. The others are left out.
pub trait LendsCatalog<Table, Index> {
    fn tables<'a>(&'a self) -> impl Iterator<Item = (&'a TableStat, &'a Table)>
    where
        Table: 'a;
    fn indexes<'a>(&'a self) -> impl Iterator<Item = (&'a IndexStat, &'a Index)>
    where
        Index: 'a;
}

/// The plans of a scan's statements for which one engine counted something that only it has. The others are left out.
pub trait LendsPlans<Own> {
    /// The source that the scan read its statements from. `None` if it read none.
    fn statements_from(&self) -> Option<&str>;
    fn plans<'a>(&'a self) -> impl Iterator<Item = LentPlan<'a, Own>>
    where
        Own: 'a;
}

pub struct LentPlan<'a, Own> {
    pub query_id: &'a str,
    pub query_identity: Option<&'a NativeQueryIdentity>,
    pub plan_id: &'a str,
    pub plan_identity: Option<&'a NativePlanIdentity>,
    pub own: &'a Own,
}

/// Name the facts of a scan that each have a place of their own, and only the ways to reach them that somebody uses.
///
/// The engine gives its view of a scan: a trait for a [`HostScan`] that also lends and takes the engine's own facts, with
/// the host's types filled in. The compiler accepts the names only for such a view, because the scan itself then says how
/// long the host's types live.
#[macro_export]
macro_rules! scan_places {
    ($own:ident in $seen:ident;
     $($kind:ident($ty:ty) $(at $place:expr)? => $get:ident $(, edit $edit:ident)? $(, set $set:ident($input:ty))?;)+) => {
        // The place of a fact is one expression by now, so that each of its functions can name it.
        $($crate::scan_places!(
            @fact $own in $seen, $crate::scan_places!(@place $own $kind $($place)?),
            $kind($ty) => $get $(, edit $edit)? $(, set $set($input))?
        );)+
    };
    (@fact $own:ident in $seen:ident, $place:expr,
     $kind:ident($ty:ty) => $get:ident $(, edit $edit:ident)? $(, set $set:ident($input:ty))?) => {
        pub fn $get<Scan: $seen>(scan: &Scan) -> Option<&$ty> {
            match scan.place($place).ok()?? {
                $own::$kind(value) => Some(value),
                _ => None,
            }
        }

        $(pub fn $edit<Scan: $seen>(scan: &mut Scan) -> Option<&mut $ty> {
            match scan.place_mut($place).ok()?? {
                $own::$kind(value) => Some(value),
                _ => None,
            }
        })?

        $(pub fn $set<Scan: $seen>(scan: &mut Scan, value: Option<$input>) -> culprit_model::Result<()> {
            scan.fill($place, value.map(|value| $own::$kind(value.into())))
        })?
    };
    (@place $own:ident $kind:ident) => { $crate::own_scan::Place::Own(&|fact| matches!(fact, $own::$kind(_))) };
    (@place $own:ident $kind:ident $place:expr) => { $place };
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

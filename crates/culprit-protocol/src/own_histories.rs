//! How an engine compares its counters over captures that follow each other.
//!
//! The host proves which captures those are: the same server, the same source, and no gap that is too long. The engine
//! says which of its captures form a series, what each of them adds to it, and which change is worth an incident.

use crate::{
    CollectionTarget, DiagnosticEvidenceRef, NativeReadContext, ObservedSample, StateSnapshotDescription,
    StatementPoint,
    counter_history::{CounterEvidence, CounterHistoryFamily},
    diagnostic_revision::Moment,
    own_incidents::OwnIncident,
    own_rows::FactOwner,
};
use culprit_model::{NativeQueryIdentity, ObservationBounds, Result, native_counters::NativeCounterSet};
use std::fmt::Debug;

/// One capture, as its engine sees it when it takes the counters from it.
pub struct HistoryCapture<'a, Dataset> {
    pub target: &'a CollectionTarget,
    pub header: &'a StateSnapshotDescription<Dataset>,
    /// Where and when the read ran, if it recorded that itself.
    pub acquisition: Option<&'a NativeReadContext>,
}

/// One row of a capture. The host has checked its receipt.
pub struct HistoryRow<'a> {
    pub reference: &'a DiagnosticEvidenceRef,
    pub sample: ObservedSample<'a>,
    pub counters: Option<&'a NativeCounterSet>,
    /// The statements that the row lists, if it's one of the engine's list of statements.
    pub statements: Vec<StatementPoint<'a>>,
}

impl<'a> HistoryRow<'a> {
    /// Its counters, if nothing but their own key and scope names them.
    pub fn plain_counters(&self) -> Option<&'a NativeCounterSet> {
        self.counters.filter(|counters| self.sample.is_plain_counters(counters))
    }
}

/// What became of a change that lasts.
pub struct FollowUp<'a> {
    pub evidence: CounterEvidence<'a>,
    pub is_over: bool,
}

/// The statement that changed more than half of the rows that all listed statements changed between two captures. It says
/// nothing about one that still ran at the later one, because the server counts a statement when it ends.
#[derive(Clone, Debug)]
pub struct ChangedMostRows<'a> {
    pub statement: &'a NativeQueryIdentity,
    pub rows: u64,
    pub of_all: u64,
    /// Its row in the earlier capture, or another row of that capture if the server saw the statement first after it.
    pub before: &'a DiagnosticEvidenceRef,
    pub after: &'a DiagnosticEvidenceRef,
    /// What the two captures enclose. It can be much longer than the trouble took.
    pub during: ObservationBounds,
}

pub trait OwnHistories: FactOwner {
    type Series: CounterHistoryFamily;
    /// What one capture adds to a series.
    type Readings: Clone + Debug;
    /// A change between such readings, as an incident recorded it.
    type Change<'a>: Copy;
    type Incident: OwnIncident;

    /// The series that a capture belongs to. `None` if one capture alone says everything.
    fn series_of(family: <Self::Incident as OwnIncident>::Family) -> Option<Self::Series>;

    /// The series that a list of statements would belong to if the read had recorded which server ran it. Such a capture
    /// can't be compared, and the ones before it can't be reached across it.
    fn series_of_unknown_server(target: &CollectionTarget, source: &str) -> Option<Self::Series>;

    /// `None` if the capture lacks what its series needs to be compared at all.
    fn readings<Dataset>(
        series: Self::Series,
        capture: &HistoryCapture<'_, Dataset>,
        rows: &[HistoryRow<'_>],
    ) -> Result<Option<Self::Readings>>;

    /// What changed so much that it's worth an incident. `before` has the readings of the captures before this one, the
    /// oldest first.
    fn incidents(now: &Self::Readings, before: &[&Self::Readings]) -> Vec<Self::Incident>;

    /// The change that an incident is about. `None` if it isn't about counters.
    fn change(incident: &Self::Incident) -> Option<Self::Change<'_>>;

    /// The series of a change. `None` if it's one of a member of a replication group: the captures of a replication have
    /// a history of their own.
    fn series(change: Self::Change<'_>) -> Option<Self::Series>;

    fn evidence(change: Self::Change<'_>) -> CounterEvidence<'_>;

    /// The two reads between which it happened. `None` for what lasts, such as a statement that got slower.
    fn happened(change: Self::Change<'_>) -> Result<Option<Moment>>;

    /// What two reads that follow each other say about something that lasts. `None` if they can't tell, and for everything
    /// that has happened by then.
    fn follow_up<'a>(
        change: Self::Change<'_>,
        now: &'a Self::Readings,
        before: &'a Self::Readings,
    ) -> Option<FollowUp<'a>>;

    /// Who changed the most rows around an incident, for a trouble that comes from changed rows. `None` for any other, and if
    /// these readings don't enclose its time. `before` is as for `incidents`.
    fn changed_most_rows<'a>(
        incident: &Self::Incident,
        now: &'a Self::Readings,
        before: &[&'a Self::Readings],
    ) -> Option<ChangedMostRows<'a>>;

    /// Whether these readings show exactly this change. `before` is as for `incidents`.
    fn lies_between(change: Self::Change<'_>, now: &Self::Readings, before: &[&Self::Readings]) -> bool;

    /// Whether these readings are the last ones of the change.
    fn ends_in(change: Self::Change<'_>, now: &Self::Readings) -> bool;

    /// Whether the one row that the change ends with still says the same. It's `ends_in` for a capture of which nothing
    /// but this row is left.
    fn confirms<Dataset>(change: Self::Change<'_>, capture: &HistoryCapture<'_, Dataset>, row: &HistoryRow<'_>)
    -> bool;
}

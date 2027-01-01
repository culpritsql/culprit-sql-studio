//! Continuity of native counter readings across distinct captures of the same scoped record.
use crate::{
    CollectionStop, CollectionTarget, DiagnosticEvidenceRef, NativeRecordIdentity, StateSnapshotDescription,
    diagnostic_scope::DiagnosticScope,
};
use chrono::{DateTime, Utc};
use culprit_model::{Counter, ObservationBounds};
use culprit_model::{Result, locate_error, parse_utc_instant};
use std::sync::Arc;
use std::time::Duration;

/// Maximum separation of observations admitted to the same counter history.
pub const MAX_COUNTER_HISTORY_SPAN: Duration = Duration::from_secs(60 * 60);

/// A candidate from this series must participate in ordering even if it cannot establish ownership.
pub struct HistoryWindow {
    index: usize,
    bounds: ObservationBounds,
    interruption: Option<HistoryBoundary>,
}

impl HistoryWindow {
    pub fn snapshot<D>(
        index: usize,
        header: &StateSnapshotDescription<D>,
        interruption: Option<HistoryBoundary>,
    ) -> Result<Self> {
        let bounds = header.observation_bounds().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        Ok(Self { index, bounds, interruption })
    }

    pub(crate) fn begins_after(&self, end: DateTime<Utc>) -> bool {
        self.bounds.start() > end
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum HistoryBoundary {
    AmbiguousClock,
    OutsideWindow,
    ChangedRole,
    UnqualifiedCapture,
}

/// Original roster indices, nearest first. Stop at the first uncertain interval and retain
/// the established prefix. Skipping a nearer missing or overlapping observation would invent continuity.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CounterHistory {
    pub preceding: Vec<usize>,
    pub boundary: Option<HistoryBoundary>,
}

impl CounterHistory {
    /// A replayed pair has the same clock requirements as the two windows selected by the journal.
    pub fn continuous(earlier: ObservationBounds, later: ObservationBounds) -> bool {
        Self::boundary(earlier, later.start()).is_none()
    }

    fn boundary(earlier: ObservationBounds, start: DateTime<Utc>) -> Option<HistoryBoundary> {
        if earlier.end() >= start {
            Some(HistoryBoundary::AmbiguousClock)
        } else if (start - earlier.end()).to_std().is_ok_and(|gap| gap > MAX_COUNTER_HISTORY_SPAN) {
            Some(HistoryBoundary::OutsideWindow)
        } else {
            None
        }
    }

    pub fn before(start: &str, mut windows: Vec<HistoryWindow>, limit: u32) -> Result<Self> {
        let mut cursor = parse_utc_instant(start)?;
        windows.sort_unstable_by_key(|window| window.bounds.end());
        let mut history = Self::default();
        while history.preceding.len() < limit as usize {
            let Some(window) = windows.pop() else { break };
            history.boundary = Self::boundary(window.bounds, cursor)
                .or_else(|| {
                    windows
                        .last()
                        .is_some_and(|older| older.bounds.end() >= window.bounds.start())
                        .then_some(HistoryBoundary::AmbiguousClock)
                })
                .or(window.interruption);
            if history.boundary.is_some() {
                break;
            }
            history.preceding.push(window.index);
            cursor = window.bounds.start();
        }
        Ok(history)
    }
}

/// Original inputs for one reported movement. A supporting reset clock belongs to the later capture.
/// Only a baseline identifies a third capture that the history reader must reopen.
#[derive(Clone, Copy)]
pub struct CounterEvidence<'a> {
    pub before: &'a DiagnosticEvidenceRef,
    pub after: &'a DiagnosticEvidenceRef,
    support: CounterSupport<'a>,
}

#[derive(Clone, Copy)]
enum CounterSupport<'a> {
    Pair,
    Baseline(&'a DiagnosticEvidenceRef),
    ResetClock(&'a DiagnosticEvidenceRef),
    LastSeen(&'a DiagnosticEvidenceRef),
}

impl<'a> CounterEvidence<'a> {
    pub fn pair(before: &'a DiagnosticEvidenceRef, after: &'a DiagnosticEvidenceRef) -> Self {
        Self { before, after, support: CounterSupport::Pair }
    }

    pub fn regression(
        start: &'a DiagnosticEvidenceRef,
        middle: &'a DiagnosticEvidenceRef,
        end: &'a DiagnosticEvidenceRef,
    ) -> Self {
        Self { before: middle, after: end, support: CounterSupport::Baseline(start) }
    }

    /// Something is missing from two captures in a row. `last_seen` is its row in the capture before them. The other two
    /// have none about it, so their rows only show who looked.
    pub fn missing(
        last_seen: &'a DiagnosticEvidenceRef,
        first: &'a DiagnosticEvidenceRef,
        second: &'a DiagnosticEvidenceRef,
    ) -> Self {
        Self { before: first, after: second, support: CounterSupport::LastSeen(last_seen) }
    }

    /// The row of what the change is about. A later capture shows under the same key whether it's over.
    pub fn subject(self) -> &'a DiagnosticEvidenceRef {
        match self.support {
            CounterSupport::LastSeen(row) => row,
            CounterSupport::Pair | CounterSupport::Baseline(_) | CounterSupport::ResetClock(_) => self.after,
        }
    }

    /// Whether its last row is about something else, because there is none about the subject any more.
    pub fn is_missing(self) -> bool {
        matches!(self.support, CounterSupport::LastSeen(_))
    }

    pub fn with_reset_clock(
        before: &'a DiagnosticEvidenceRef,
        after: &'a DiagnosticEvidenceRef,
        clock: &'a DiagnosticEvidenceRef,
    ) -> Self {
        Self { before, after, support: CounterSupport::ResetClock(clock) }
    }

    /// The row of the first of three captures.
    pub fn baseline(self) -> Option<&'a DiagnosticEvidenceRef> {
        match self.support {
            CounterSupport::Baseline(start) | CounterSupport::LastSeen(start) => Some(start),
            CounterSupport::Pair | CounterSupport::ResetClock(_) => None,
        }
    }

    pub fn prerequisites(self) -> impl Iterator<Item = &'a DiagnosticEvidenceRef> {
        let support = match self.support {
            CounterSupport::Pair => None,
            CounterSupport::Baseline(row) | CounterSupport::ResetClock(row) | CounterSupport::LastSeen(row) => {
                Some(row)
            }
        };
        std::iter::once(self.before).chain(support)
    }
}

pub struct CounterEndpoint<'a> {
    pub reference: &'a DiagnosticEvidenceRef,
    pub at: &'a str,
    pub value: Counter,
}

impl CounterEndpoint<'_> {
    pub fn increase_from(&self, earlier: &Self, source_name: &str) -> Option<u64> {
        let bounds = ObservationBounds::new(earlier.at, self.at)?;
        if !bounds.has_positive_duration()
            || !bounds.duration_at_most(MAX_COUNTER_HISTORY_SPAN)
            || earlier.reference.source_scope_id != self.reference.source_scope_id
            || earlier.reference.capture == self.reference.capture
            || earlier.reference.native_key != self.reference.native_key
            || !matches!(&self.reference.native_key, NativeRecordIdentity::Operational { source, .. } if source == source_name)
            || !earlier.reference.is_valid()
            || !self.reference.is_valid()
        {
            return None;
        }
        self.value.get().checked_sub(earlier.value.get()).filter(|delta| *delta > 0)
    }
}

/// One series of captures whose counters are compared.
pub trait CounterHistoryFamily: Copy + Eq {
    /// How many captures before the current one a comparison needs.
    fn depth(self) -> u32;
    /// The name of the series in the keys that the host stores.
    fn namespace(self) -> &'static str;
}

pub trait CounterHistoryCapture {
    type Dataset;
    type Family: CounterHistoryFamily;

    fn counter_history_family(&self) -> Option<Self::Family>;
    fn counter_history_database_series(&self) -> Option<Self::Family>;
    fn counter_history_snapshot(&self) -> Option<&StateSnapshotDescription<Self::Dataset>>;
    fn same_counter_history_origin(&self, other: &Self) -> bool;
    fn same_counter_history_partition(&self, other: &Self) -> bool;
}

/// Bind the nearest originals by native clock. A capture with a changed or unknown owner interrupts continuity.
pub fn counter_history_predecessors<'a, Source: CounterHistoryCapture + 'a>(
    current: &Source,
    candidates: impl IntoIterator<Item = (usize, &'a Source)>,
) -> Result<Vec<usize>> {
    let Some(family) = current.counter_history_family() else { return Ok(vec![]) };
    let header =
        current.counter_history_snapshot().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    let mut times = Vec::new();
    for (index, source) in candidates {
        if !current.same_counter_history_origin(source) {
            continue;
        }
        let admitted =
            current.same_counter_history_partition(source) && source.counter_history_family() == Some(family);
        let interruption = if admitted {
            None
        } else if source.counter_history_database_series() == Some(family) {
            // A closer raw capture must block comparisons, even when its physical owner was lost.
            Some(HistoryBoundary::UnqualifiedCapture)
        } else {
            continue;
        };
        let prior =
            source.counter_history_snapshot().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        times.push(HistoryWindow::snapshot(index, prior, interruption)?);
    }
    Ok(CounterHistory::before(&header.observed_from, times, family.depth())?.preceding)
}

pub trait AdjacentCounterReadings {
    type Change;

    /// `before` has the readings of the captures before this one, the oldest first.
    fn changes_after(&self, before: &[&Self]) -> Vec<Self::Change>;
}

/// Bound at the original capture. The diagnostic scope already owns the target, partition and
/// source. A pair needs only these coordinates and the two acquisition clocks to prove continuity.
#[derive(Clone, Debug)]
pub struct AdjacentCounters<ScopeSource, T> {
    scope: Arc<DiagnosticScope<ScopeSource>>,
    bounds: ObservationBounds,
    readings: T,
}

impl<ScopeSource, T> AdjacentCounters<ScopeSource, T> {
    pub fn new(scope: &Arc<DiagnosticScope<ScopeSource>>, bounds: ObservationBounds, readings: T) -> Self {
        Self { scope: Arc::clone(scope), bounds, readings }
    }

    pub fn readings(&self) -> &T {
        &self.readings
    }

    pub fn previous<'a>(&self, before: &'a Self) -> Option<&'a T> {
        (self.scope.source == before.scope.source
            && self.scope.target == before.scope.target
            && self.scope.partition == before.scope.partition
            && CounterHistory::continuous(before.bounds, self.bounds))
        .then_some(&before.readings)
    }

    /// The readings of the last capture before this one, if nothing is missing between the two. Journal pins can come in any
    /// order, so the native clocks decide it.
    pub fn directly_before<'a>(&self, before: impl IntoIterator<Item = &'a Self>) -> Option<&'a T>
    where
        ScopeSource: 'a,
        T: 'a,
    {
        self.previous(before.into_iter().max_by_key(|capture| capture.bounds.end())?)
    }

    /// The readings of the captures before this one, if each of them leads to the next one and the last one to this. A
    /// recorded change names every capture by its part in it, so nobody puts them in another order here.
    pub fn following<'a>(&'a self, before: &[&'a Self]) -> Option<Vec<&'a T>> {
        let next = before.iter().copied().skip(1).chain([self]);
        before.iter().zip(next).map(|(capture, next)| next.previous(capture)).collect()
    }

    /// Like `following`, for captures in any order. Journal pins and archive participants have none, so the native clocks
    /// decide it.
    pub fn readings_before<'a>(&'a self, before: impl IntoIterator<Item = &'a Self>) -> Option<Vec<&'a T>> {
        let mut before: Vec<_> = before.into_iter().collect();
        before.sort_by_key(|capture| capture.bounds.end());
        self.following(&before)
    }

    /// Whether they were read in this database.
    pub fn is_of(&self, target: &CollectionTarget) -> bool {
        self.scope.target == *target
    }
}

impl<ScopeSource, T: AdjacentCounterReadings> AdjacentCounters<ScopeSource, T> {
    pub fn changes_since<'a>(&'a self, before: impl IntoIterator<Item = &'a Self>) -> Vec<T::Change> {
        self.readings_before(before).map_or_else(Vec::new, |before| self.readings.changes_after(&before))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AdjacentCounterReadings, AdjacentCounters, CounterEvidence, CounterHistory, DiagnosticEvidenceRef,
        HistoryBoundary, HistoryWindow, NativeRecordIdentity, StateSnapshotDescription,
    };
    use crate::{
        REPRESENTATION_VERSION, SourcePartition, TelemetryRange, TelemetryStream, batch_id,
        diagnostic_scope::{DiagnosticPopulation, DiagnosticScope},
    };
    use culprit_model::{CaptureIdentity, DatabaseIdentity, EngineId, MeasurementScope, plan::digest};
    use std::sync::Arc;

    fn sample(start: &str, end: &str) -> StateSnapshotDescription<()> {
        StateSnapshotDescription {
            dataset: (),
            observed_from: start.to_owned(),
            observed_until: end.to_owned(),
            records: 0,
            sources: Vec::new(),
        }
    }

    #[test]
    fn selection_and_replay_agree_at_exact_counter_clock_boundaries() {
        let earlier = sample("2026-01-15T00:00:00Z", "2026-01-15T02:01:00+02:00");
        for (next, expected) in [
            ("2026-01-15T00:00:59.999999999Z", Some(HistoryBoundary::AmbiguousClock)),
            ("2026-01-15T00:01:00Z", Some(HistoryBoundary::AmbiguousClock)),
            ("2026-01-15T00:01:00.000000001Z", None),
            ("2026-01-15T01:01:00Z", None),
            ("2026-01-15T01:01:00.000000001Z", Some(HistoryBoundary::OutsideWindow)),
        ] {
            let later = sample(next, next);
            let previous = HistoryWindow::snapshot(9, &earlier, None).unwrap();
            let selection = CounterHistory::before(next, vec![previous], 1).unwrap();
            assert_eq!(selection.boundary, expected, "{next}");
            assert_eq!(selection.preceding, if expected.is_none() { vec![9] } else { vec![] });
            assert_eq!(
                CounterHistory::continuous(earlier.observation_bounds().unwrap(), later.observation_bounds().unwrap(),),
                expected.is_none(),
                "{next}"
            );
        }
    }

    fn row(read: &str) -> DiagnosticEvidenceRef {
        let capture = CaptureIdentity { observation_id: read.into(), revision: None };
        DiagnosticEvidenceRef {
            origin: Default::default(),
            batch_id: batch_id(read, TelemetryStream::OperationalSamples).unwrap(),
            capture,
            manifest_sha256: digest(b"manifest").into(),
            source_scope_id: digest(b"scope"),
            stream: TelemetryStream::OperationalSamples,
            native_key: NativeRecordIdentity::Operational { source: "members".into(), key: read.into() },
            record_id: digest(b"record").into(),
            payload_sha256: digest(b"payload").into(),
            representation_version: REPRESENTATION_VERSION,
            row_ordinal: 0,
        }
    }

    /// Two captures show that something is gone, but only the one before them has a row about it.
    #[test]
    fn what_is_missing_is_named_by_its_last_row_and_a_change_by_its_newest_one() {
        let [start, middle, end] = ["start", "middle", "end"].map(row);
        let gone = CounterEvidence::missing(&start, &middle, &end);
        assert!(gone.is_missing());
        assert_eq!((gone.subject(), gone.before, gone.after), (&start, &middle, &end));
        assert_eq!(gone.baseline(), Some(&start), "whoever checks it has to read the first capture as well");
        assert_eq!(gone.prerequisites().collect::<Vec<_>>(), [&middle, &start]);
        for change in [CounterEvidence::pair(&middle, &end), CounterEvidence::regression(&start, &middle, &end)] {
            assert_eq!((change.subject(), change.is_missing()), (&end, false));
        }
    }

    #[test]
    fn a_nearer_interrupted_or_overlapping_counter_read_cannot_be_skipped() {
        let start = "2026-01-15T00:05:00Z";
        let first = sample("2026-01-15T00:00:00Z", "2026-01-15T00:01:00Z");
        let second = sample("2026-01-15T00:02:00Z", "2026-01-15T00:03:00Z");
        let third = sample("2026-01-15T00:03:30Z", "2026-01-15T00:04:00Z");
        let readings = vec![
            HistoryWindow::snapshot(2, &third, None).unwrap(),
            HistoryWindow::snapshot(0, &first, None).unwrap(),
            HistoryWindow::snapshot(1, &second, Some(HistoryBoundary::UnqualifiedCapture)).unwrap(),
        ];
        let result = CounterHistory::before(start, readings, 2).unwrap();
        assert_eq!(result.preceding, [2]);
        assert_eq!(result.boundary, Some(HistoryBoundary::UnqualifiedCapture));

        let touching = sample("2026-01-15T00:03:00Z", "2026-01-15T00:04:00Z");
        let readings = vec![
            HistoryWindow::snapshot(2, &touching, None).unwrap(),
            HistoryWindow::snapshot(1, &second, None).unwrap(),
        ];
        let result = CounterHistory::before(start, readings, 2).unwrap();
        assert!(result.preceding.is_empty());
        assert_eq!(result.boundary, Some(HistoryBoundary::AmbiguousClock));
    }

    fn capture(source: &str, partition: SourcePartition, start: &str, end: &str) -> AdjacentCounters<(), String> {
        let engine = EngineId::from_static("fixture");
        let scope = DiagnosticScope {
            target: DatabaseIdentity::server(engine, "orders", "db.example.test", 1000, None).into(),
            partition,
            source: source.into(),
            population: DiagnosticPopulation::Source { source: (), range: TelemetryRange::Current },
            measurement_scope: MeasurementScope::Database,
            native_epoch: None,
            only_writer: false,
            hidden_start: None,
        };
        AdjacentCounters::new(&Arc::new(scope), sample(start, end).observation_bounds().unwrap(), start.to_owned())
    }

    /// What it saw before.
    impl AdjacentCounterReadings for String {
        type Change = String;

        fn changes_after(&self, before: &[&Self]) -> Vec<String> {
            before.iter().map(|&start| start.clone()).collect()
        }
    }

    /// The engine gets what its counters said before, and never has to ask whether something lies in between.
    #[test]
    fn earlier_captures_come_oldest_first_and_only_without_a_gap() {
        let target = || SourcePartition::Target;
        let at = |start, end| capture("counters", target(), start, end);
        let first = at("2026-01-15T00:00:00Z", "2026-01-15T00:01:00Z");
        let second = at("2026-01-15T00:10:00Z", "2026-01-15T00:11:00Z");
        let now = at("2026-01-15T00:20:00Z", "2026-01-15T00:21:00Z");
        let starts = ["2026-01-15T00:00:00Z", "2026-01-15T00:10:00Z"];
        assert_eq!(now.following(&[&first, &second]).unwrap(), starts);
        assert!(now.following(&[&second, &first]).is_none(), "a recorded change names them the wrong way round");
        assert!(now.following(&[]).unwrap().is_empty());
        for in_any_order in [[&first, &second], [&second, &first]] {
            assert_eq!(now.changes_since(in_any_order), starts);
            assert_eq!(now.readings_before(in_any_order).unwrap(), starts);
        }
        let of = |name| DatabaseIdentity::server(EngineId::from_static("fixture"), name, "db.example.test", 1000, None);
        assert!(now.is_of(&of("orders").into()) && !now.is_of(&of("stock").into()));

        let long_ago = at("2026-01-14T22:00:00Z", "2026-01-14T22:01:00Z");
        let overlapping = at("2026-01-15T00:10:30Z", "2026-01-15T00:12:00Z");
        let elsewhere = capture("others", target(), "2026-01-15T00:12:00Z", "2026-01-15T00:13:00Z");
        for (gap, reason) in [
            (&long_ago, "more than an hour before the next one"),
            (&overlapping, "it ran at the same time as another one"),
            (&elsewhere, "another source"),
        ] {
            assert!(
                now.readings_before([gap, &second]).is_none() && now.changes_since([gap, &second]).is_empty(),
                "{reason}"
            );
        }
        assert!(second.following(&[&now]).is_none(), "a later one");
    }
}

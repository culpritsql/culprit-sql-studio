//! One operation's file inventory. Every decoded input is admitted before it reaches history preparation.
use culprit_checks::history::{HISTORY_SECONDS, HistoryReader, HistoryWindow, trends::Counters};
use culprit_core::{
    SnapshotDraft as Snapshot,
    analysis::history::{DatedScan, EventHistory, OverviewScan, Preparation, PreparedHistory, ScanHistory},
};
use culprit_model::{
    CollectorNote, Engine, Roster,
    error::Result,
    i18n::{Message, MessageValue},
    period::epoch,
};
use std::{
    cell::{Cell, OnceCell},
    path::{Path, PathBuf},
};

mod inputs;
#[cfg(test)]
mod tests;
use inputs::{Baseline, ReadResult};
pub(super) use inputs::{ReadFailure, pointer, present, summary};

const HISTORY_NOTE: &str = "saved-history";

/// One scan can supply several kinds of evidence. These counts describe the reads made by one operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistoryReadCounts {
    pub usable: u32,
    pub missing_sidecars: u32,
    pub incompatible: u32,
    pub unreadable: u32,
}

impl HistoryReadCounts {
    /// Optional sidecars can legitimately be absent, for example on a non-cumulative scan.
    pub fn diagnostic(self) -> Option<Message> {
        (self.unreadable != 0 || self.incompatible != 0).then(|| {
            culprit_model::message!(
                "engine.history.incomplete",
                usable = MessageValue::Count(f64::from(self.usable)),
                incompatible = MessageValue::Count(f64::from(self.incompatible)),
                unreadable = MessageValue::Count(f64::from(self.unreadable))
            )
        })
    }

    fn record<T>(&mut self, input: ReadResult<T>) -> Option<T> {
        let count = match &input {
            Ok(_) => &mut self.usable,
            Err(ReadFailure::MissingSidecar) => &mut self.missing_sidecars,
            Err(ReadFailure::Incompatible) => &mut self.incompatible,
            Err(ReadFailure::Unreadable) => &mut self.unreadable,
        };
        *count = count.saturating_add(1);
        input.ok()
    }
}

pub struct SavedHistory<'a> {
    dir: &'a Path,
    roster: &'a Roster,
    ids: OnceCell<Vec<String>>,
    scans: OnceCell<Vec<DatedScan>>,
    counts: Cell<HistoryReadCounts>,
}

impl<'a> SavedHistory<'a> {
    pub fn new(dir: &'a Path, roster: &'a Roster) -> Self {
        Self { dir, roster, ids: OnceCell::new(), scans: OnceCell::new(), counts: Cell::default() }
    }

    pub fn counts(&self) -> HistoryReadCounts {
        self.counts.get()
    }

    pub(crate) fn prepare(
        &self,
        mode: Preparation<'_>,
        snapshot: &mut Snapshot,
        engine: Engine,
    ) -> Result<PreparedHistory> {
        let prepared = mode.apply(snapshot, engine, self)?;
        snapshot.notes.retain(|note| note.collector != HISTORY_NOTE);
        if let Some(message) = self.counts().diagnostic() {
            snapshot.notes.push(CollectorNote::recorded(HISTORY_NOTE, message));
        }
        Ok(prepared)
    }

    fn record<T>(&self, result: ReadResult<T>) -> Option<T> {
        let mut counts = self.counts();
        let usable = counts.record(result);
        self.counts.set(counts);
        usable
    }

    fn ids(&self) -> &[String] {
        self.ids.get_or_init(|| {
            super::report_ids(self.dir).unwrap_or_else(|_| {
                let _ = self.record::<()>(Err(ReadFailure::Unreadable));
                Vec::new()
            })
        })
    }

    fn report(&self, id: &str) -> ReadResult<PathBuf> {
        super::report_path(self.dir, id).map_err(|_| ReadFailure::Unreadable)
    }

    fn counters_for(&self, id: &str) -> Option<Counters> {
        self.record(self.report(id).and_then(|path| inputs::counters(&path, self.roster)))
    }

    pub fn counters_history(&self, now: &str) -> Vec<Counters> {
        let oldest = epoch(now).map(|time| time - HISTORY_SECONDS).unwrap_or(f64::MIN);
        // The filename can narrow the read to a second. Only the observation decides the boundary.
        let oldest_file_second = oldest.floor();
        let history = self
            .ids()
            .iter()
            .filter(|id| super::id_epoch(id).is_none_or(|at| at >= oldest_file_second))
            .filter_map(|id| self.counters_for(id))
            .filter(|c| epoch(&c.taken_at).is_some_and(|at| at >= oldest));
        ordered_counters(history)
    }
}

fn ordered_counters(history: impl Iterator<Item = Counters>) -> Vec<Counters> {
    let mut counters: Vec<_> = history.collect();
    counters.sort_by_cached_key(|point| {
        let id = point.reference.as_ref().and_then(|reference| reference.id.as_deref());
        super::scan_time(&point.taken_at, id)
    });
    counters
}

impl HistoryReader for SavedHistory<'_> {
    fn counters(&self, window: HistoryWindow) -> Vec<Counters> {
        let history = self
            .scans()
            .iter()
            .filter(|scan| window.includes_file(scan.at))
            .filter_map(|scan| self.counters_for(&scan.id))
            .filter(|c| window.includes(&c.taken_at));
        ordered_counters(history)
    }
}

impl ScanHistory for SavedHistory<'_> {
    fn scans(&self) -> &[DatedScan] {
        self.scans.get_or_init(|| {
            self.ids().iter().filter_map(|id| Some(DatedScan { at: super::id_epoch(id)?, id: id.clone() })).collect()
        })
    }

    fn overview_scans(&self) -> Vec<OverviewScan> {
        let mut scans: Vec<_> = self
            .ids()
            .iter()
            .filter_map(|id| {
                self.record(self.report(id).and_then(|path| {
                    let summary = summary(&path.with_extension("summary.json"))?;
                    (summary.id == *id).then_some(summary).ok_or(ReadFailure::Unreadable)
                }))
            })
            .filter(|s| s.workload_population.is_none())
            .map(|s| OverviewScan { id: s.id, taken_at: s.taken_at })
            .collect();
        scans.sort_by_cached_key(|scan| std::cmp::Reverse(super::scan_time(&scan.taken_at, Some(&scan.id))));
        scans
    }

    fn snapshot(&self, id: &str) -> Option<Snapshot> {
        self.record(self.report(id).and_then(|path| Baseline::Full.read(&path, self.roster)))
    }

    fn operational(&self, id: &str) -> Option<Snapshot> {
        self.record(self.report(id).and_then(|path| Baseline::Operational.read(&path, self.roster)))
    }

    fn events(&self, current: &Snapshot, start: f64, end: f64) -> Result<EventHistory> {
        crate::history::events_traced(self.dir, start, end, Some(current), self.roster)
    }

    fn index_events(&self, current: &Snapshot, start: f64, end: f64) -> Result<Option<EventHistory>> {
        match self.events(current, start, end) {
            Ok(events) => Ok(Some(events)),
            Err(error) => Ok(self.record(Err(ReadFailure::from_report(&error)))),
        }
    }
}

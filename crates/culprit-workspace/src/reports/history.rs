//! One operation's file inventory. Every decoded input is admitted before it reaches history preparation.
use culprit_checks::history::{HistoryReader, HistoryWindow, trends::Counters};
use culprit_core::{
    SnapshotDraft as Snapshot,
    analysis::history::{DatedScan, EventHistory, OverviewScan, ScanHistory},
};
use culprit_model::{Roster, error::Result};
use std::{cell::OnceCell, path::Path};

pub struct SavedHistory<'a> {
    dir: &'a Path,
    roster: &'a Roster,
    scans: OnceCell<Vec<DatedScan>>,
}

impl<'a> SavedHistory<'a> {
    pub fn new(dir: &'a Path, roster: &'a Roster) -> Self {
        Self { dir, roster, scans: OnceCell::new() }
    }
}

impl HistoryReader for SavedHistory<'_> {
    fn counters(&self, window: HistoryWindow) -> Vec<Counters> {
        self.scans()
            .iter()
            .filter(|scan| window.includes_file(scan.at))
            .filter_map(|scan| super::read_counters(self.dir, &scan.id, self.roster))
            .filter(|c| window.includes(&c.taken_at))
            .collect()
    }
}

impl ScanHistory for SavedHistory<'_> {
    fn scans(&self) -> &[DatedScan] {
        self.scans.get_or_init(|| {
            super::report_ids(self.dir)
                .into_iter()
                .filter_map(|id| Some(DatedScan { at: super::id_epoch(&id)?, id }))
                .collect()
        })
    }

    fn overview_scans(&self) -> Vec<OverviewScan> {
        super::list(self.dir)
            .unwrap_or_default()
            .into_iter()
            .filter(|s| s.workload_population.is_none())
            .map(|s| OverviewScan { id: s.id, taken_at: s.taken_at })
            .collect()
    }

    fn snapshot(&self, id: &str) -> Option<Snapshot> {
        let path = super::report_path(self.dir, id).ok()?;
        super::load_snapshot_for_history(&path, self.roster).ok()
    }

    fn operational(&self, id: &str) -> Option<Snapshot> {
        let path = super::report_path(self.dir, id).ok()?;
        let snapshot = super::load_counter_baseline_snapshot(&path).ok()?;
        super::admit_history(&snapshot, self.roster).ok()?;
        Some(snapshot)
    }

    fn events(&self, current: &Snapshot, start: f64, end: f64) -> Result<EventHistory> {
        let (events, inputs) = crate::history::events_traced(self.dir, start, end, Some(current), self.roster)?;
        Ok(EventHistory { events, inputs })
    }
}

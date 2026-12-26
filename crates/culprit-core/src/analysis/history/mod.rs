//! Bind the portable history preparation to an admitted snapshot and its native counter proofs.
//! The reader owns storage. Every observation it yields must have passed owner admission.

mod baselines;
mod indexes;

use culprit_checks::history::{
    HistoryReader, ages,
    trends::{Counters, PreviousWindow, WorkloadPreparation, plan_mark},
};

use crate::{ChangeEvent, SnapshotDraft as Snapshot};
use culprit_model::{
    Engine,
    engine_access::EngineAccess,
    error::Result,
    identity::{BaselineReference, ScanReference},
    resources::CountBaseline,
};

pub use baselines::{apply_native_baselines, apply_operations, growth_baseline, has_digest_start, start_digest_at};
pub use indexes::{MAX_BACKFILL, date_new_indexes, set_aside_replica_usage};

/// The file clock narrows I/O. Eligibility always uses the timestamp in the admitted observation.
pub struct DatedScan {
    pub id: String,
    pub at: f64,
}

pub struct OverviewScan {
    pub id: String,
    pub taken_at: String,
}

pub struct EventHistory {
    pub events: Vec<ChangeEvent>,
    pub inputs: Vec<ScanReference>,
    /// When the newest scan was taken whose changes nobody read. An index can have come up to then without an event.
    pub unread_until: Option<String>,
}

pub trait ScanHistory: HistoryReader {
    /// Ordered from oldest to newest, with unparseable clocks omitted.
    fn scans(&self) -> &[DatedScan];
    /// Unpartitioned observations only, newest first.
    fn overview_scans(&self) -> Vec<OverviewScan>;
    fn snapshot(&self, id: &str) -> Option<Snapshot>;
    /// Only the columns needed to compare operational readings, excluding heavy query and table data.
    fn operational(&self, id: &str) -> Option<Snapshot>;
    fn events(&self, current: &Snapshot, start: f64, end: f64) -> Result<EventHistory>;
    /// An unavailable timeline cannot establish the absence of an index reset.
    /// A best-effort reader may record the failure and withhold the entire age comparison. Every index may then be new.
    fn index_events(&self, current: &Snapshot, start: f64, end: f64) -> Result<Option<EventHistory>> {
        self.events(current, start, end).map(Some)
    }
}

pub enum Preparation<'a> {
    Scan { previous: Option<&'a Snapshot>, recorded: Vec<ChangeEvent> },
    Replay,
}

#[derive(Default)]
pub struct PreparedHistory {
    pub changes: Vec<ChangeEvent>,
    pub age_inputs: Vec<BaselineReference>,
}

impl Preparation<'_> {
    /// Refresh comparable counters in both modes. Index ages, table growth and observed activity are
    /// capture evidence, so only a new scan may establish them.
    pub fn apply(self, snapshot: &mut Snapshot, engine: Engine, history: &impl ScanHistory) -> Result<PreparedHistory> {
        culprit_model::ResolvedServer::open(&snapshot.server, engine)?;
        let previous = match &self {
            Self::Scan { previous, .. } => {
                set_aside_replica_usage(snapshot, engine);
                *previous
            }
            Self::Replay => None,
        };
        self.prepare_workload(snapshot, history);
        let prepared = match self {
            Self::Scan { recorded, .. } => {
                let changes =
                    super::history_diff::diff_in(previous, snapshot, recorded, EngineAccess::admitted(engine));
                let age_inputs = date_new_indexes(history, snapshot, &changes, engine)?;
                snapshot.sizes_before = growth_baseline(history, snapshot);
                PreparedHistory { changes, age_inputs }
            }
            Self::Replay => PreparedHistory::default(),
        };
        apply_operations(history, snapshot, previous, engine);
        apply_native_baselines(history, snapshot, previous);
        Ok(prepared)
    }

    pub fn prepare_workload(&self, snapshot: &mut Snapshot, history: &impl HistoryReader) {
        let baseline = self.refresh_counters(snapshot, history);
        match self {
            Self::Scan { previous, .. } => {
                snapshot.evictions_before =
                    baseline.or_else(|| previous.and_then(|prior| eviction_comparison(prior, snapshot)));
            }
            Self::Replay if baseline.is_some() => snapshot.evictions_before = baseline,
            Self::Replay => {}
        }
    }

    fn refresh_counters(&self, snapshot: &mut Snapshot, history: &impl HistoryReader) -> Option<CountBaseline> {
        let current = counters(snapshot)?;
        let prior = match self {
            Self::Scan { previous, .. } => previous.filter(|prior| prior.same_database(snapshot)).and_then(|prior| {
                Some(PreviousWindow {
                    workload: prior.workload.as_ref()?,
                    measurement: prior.identified_measurement()?,
                    scan: ScanReference::from(prior),
                })
            }),
            Self::Replay => None,
        };
        let preparation = match self {
            Self::Scan { .. } => WorkloadPreparation::Scan { previous: prior.as_ref() },
            Self::Replay => WorkloadPreparation::Replay,
        };
        preparation.apply(snapshot.workload.as_mut()?, &current, history)
    }
}

/// Persist only identified, comparable running totals.
pub fn recorded_counters(snapshot: &Snapshot) -> Option<Counters> {
    Some(counters(snapshot)?.with_query_details(snapshot.workload.as_ref()?, |plan| plan_mark(plan.portable())))
}

pub fn counters(snapshot: &Snapshot) -> Option<Counters> {
    let workload = snapshot.workload.as_ref().filter(|w| w.is_cumulative())?;
    if !snapshot.measurement_consistency().allows_comparison() {
        return None;
    }
    Some(Counters::capture(
        workload,
        ScanReference::from(snapshot),
        &snapshot.server.database,
        snapshot.identified_measurement(),
    ))
}

/// Only counts from comparable, identified workloads can establish a prior eviction reading.
pub fn eviction_comparison(previous: &Snapshot, current: &Snapshot) -> Option<CountBaseline> {
    if !previous.same_database(current) {
        return None;
    }
    CountBaseline::in_context(
        ScanReference::from(previous),
        previous.workload.as_ref()?.eviction_rounds?,
        current.workload.as_ref()?.eviction_rounds?,
        &previous.identified_measurement()?,
        &current.identified_measurement()?,
    )
}

pub fn index_event(event: &ChangeEvent) -> ages::Evidence<'_> {
    ages::Evidence {
        kind: event.kind,
        source: event.source,
        action: event.action,
        table: event.table.as_ref(),
        object: event.object.as_deref(),
        at: &event.at,
        start: event.start(),
    }
}

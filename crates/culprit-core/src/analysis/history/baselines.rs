//! Select bounded, earlier observations. Each source owner checks its own counter populations.
use super::{ResolvedEngine, ScanHistory, Snapshot};
use crate::{ContentionBaseline, EscalationBaseline, operations};
use culprit_checks::history::baselines::{CounterWindow, MAX_COUNTER_READS, UnchangedCounters};
use culprit_model::period::epoch;
use culprit_model::resources::SizeBaseline;
use std::borrow::Cow;

const MAX_BASELINE_READS: usize = 32;

pub fn apply_native_baselines(history: &impl ScanHistory, snapshot: &mut Snapshot, immediate: Option<&Snapshot>) {
    let id = snapshot.id.clone();
    let taken_at = snapshot.taken_at.clone();
    let earlier = |key: &str, time: &str| key != id && predates(time, &taken_at);
    // Keep storage lazy even for a registered owner. A usable immediate scan avoids any directory lookup.
    let saved = std::iter::once_with(|| history.overview_scans())
        .flatten()
        .filter(|summary| earlier(&summary.id, &summary.taken_at))
        .take(MAX_BASELINE_READS)
        .filter_map(|summary| history.snapshot(&summary.id))
        .map(Cow::Owned);
    let mut candidates = immediate.into_iter().map(Cow::Borrowed).chain(saved).filter(|previous| {
        earlier(&previous.id, &previous.taken_at)
            && previous.options.as_ref().is_none_or(|options| options.workload_population.is_none())
    });
    crate::engines::native_spec_for_id(&snapshot.server.engine).apply_native_baselines(snapshot, &mut candidates);
}

fn predates(before: &str, after: &str) -> bool {
    culprit_model::time::canonical_time(before)
        .ok()
        .zip(culprit_model::time::canonical_time(after).ok())
        .is_some_and(|(before, after)| before < after)
}

/// Hours a growth baseline must be behind the scan: under that, a size difference is noise turned into a rate.
const GROWTH_MIN_HOURS: f64 = culprit_model::workload::PER_DAY_MIN_HOURS;
/// Scans read, newest first, looking for one old enough of the same database.
const GROWTH_CANDIDATES: usize = 5;

/// How big each table was at the newest earlier scan of the same database that is at least [`GROWTH_MIN_HOURS`] old.
/// The scan just before is often minutes old; growth measured over minutes and stretched to a day is no measurement.
pub fn growth_baseline(history: &impl ScanHistory, current: &Snapshot) -> Option<SizeBaseline> {
    let cutoff = epoch(&current.taken_at)? - GROWTH_MIN_HOURS * 3600.0;
    history
        .scans()
        .iter()
        .rev()
        .filter(|scan| scan.at <= cutoff)
        .take(GROWTH_CANDIDATES)
        .filter_map(|scan| history.snapshot(&scan.id))
        .filter(|p| epoch(&p.taken_at).is_some_and(|t| t <= cutoff))
        .find(|p| p.same_database(current) && !p.tables.is_empty())
        .and_then(|p| crate::signals::size_baseline(&p))
}

/// Counter comparison remains independent of the selected plan or workload population.
pub fn apply_operations(
    history: &impl ScanHistory,
    snapshot: &mut Snapshot,
    immediate: Option<&Snapshot>,
    engine: ResolvedEngine,
) {
    if !operations::has_baseline_inputs(snapshot) {
        return;
    }
    let minutes = snapshot.options.as_ref().map_or(culprit_model::window::MINUTES_PER_DAY, |o| o.window_in_minutes());
    let Some(window) = CounterWindow::new(&snapshot.taken_at, minutes) else { return };
    let immediate = immediate
        .filter(|p| p.id != snapshot.id && p.same_database(snapshot))
        .and_then(|p| Some((window.age(&p.taken_at, true)?, p)));
    let immediate_id = immediate.map(|(_, p)| p.id.as_str());
    let saved = history
        .scans()
        .iter()
        .rev()
        .filter(|scan| scan.id != snapshot.id && window.includes_file(scan.at))
        .take(MAX_COUNTER_READS)
        .filter(|scan| Some(scan.id.as_str()) != immediate_id)
        .filter_map(|scan| history.operational(&scan.id))
        .filter(|p| p.same_database(snapshot))
        .filter_map(|p| Some((window.age(&p.taken_at, false)?, p)));

    // The immediate scan can include every retained plan and query. Only disk reads need owned snapshots.
    let candidates =
        immediate.into_iter().map(|(age, p)| (age, Cow::Borrowed(p))).chain(saved.map(|(age, p)| (age, Cow::Owned(p))));
    let Some(baselines) = window.choose(
        candidates,
        |prior| {
            EscalationBaseline::from_scan(prior, snapshot).is_some()
                || ContentionBaseline::from_scan(prior, snapshot).is_some()
        },
        |prior| unchanged_counters(prior, snapshot),
    ) else {
        return;
    };

    operations::compare_in(&baselines.closest, snapshot, engine);
    snapshot.escalations_before =
        baselines.escalations().and_then(|prior| EscalationBaseline::from_scan(prior, snapshot));
    snapshot.contention_before =
        baselines.contention().and_then(|prior| ContentionBaseline::from_scan(prior, snapshot));
}

fn unchanged_counters(previous: &Snapshot, current: &Snapshot) -> UnchangedCounters {
    let measured = || current.indexes.iter().filter(|index| index.contention.is_some());
    UnchangedCounters {
        escalations: EscalationBaseline::from_scan(previous, current).is_some_and(|baseline| {
            measured().all(|index| baseline.since(current, &index.schema, &index.table) == Some(0.0))
        }),
        contention: ContentionBaseline::from_scan(previous, current).is_some_and(|baseline| {
            measured().all(|index| baseline.since(index).is_some_and(|d| d.waits == 0.0 && d.wait_ms == 0.0))
        }),
    }
}

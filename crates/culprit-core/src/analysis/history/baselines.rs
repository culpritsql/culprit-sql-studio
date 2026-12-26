//! Select bounded, earlier observations. Each source owner checks its own counter populations.
use super::{Engine, ScanHistory, Snapshot};
use crate::{engines::place::engine_of, operations};
use culprit_checks::history::baselines::{
    CounterWindow, EarlierScan, GROWTH_CANDIDATES, MAX_COUNTER_READS, growth_cutoff, predates,
};
use culprit_model::period::epoch;
use culprit_model::resources::SizeBaseline;
use std::borrow::Cow;

const MAX_BASELINE_READS: usize = 32;

pub fn apply_native_baselines(history: &impl ScanHistory, snapshot: &mut Snapshot, immediate: Option<&Snapshot>) {
    let Some(engine) = engine_of(&snapshot.server.engine) else { return };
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
    engine.start_at_newest(snapshot, &mut candidates);
}

/// How big each table was at the newest earlier scan of the same database that is old enough for a daily growth rate.
/// The scan just before is often minutes old; growth measured over minutes and stretched to a day is no measurement.
pub fn growth_baseline(history: &impl ScanHistory, current: &Snapshot) -> Option<SizeBaseline> {
    let cutoff = growth_cutoff(&current.taken_at)?;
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
    engine: Engine,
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
    let own = engine_of(&engine.id());
    let own_since = own.map(|own| own.counted_since(snapshot));
    let since = move |earlier: &Snapshot| own_since.as_ref().map(|since| since(earlier)).unwrap_or_default();
    let candidates = candidates.map(move |(age, scan)| EarlierScan { age, since: since(&scan), scan });
    let Some(baselines) = window.choose(candidates) else { return };

    operations::compare_in(baselines.closest(), snapshot, engine);
    if let Some(own) = own {
        own.start_counters(snapshot, &|group| baselines.start_of(group).map(|scan| &**scan));
    }
}

/// Whether the counters that a digest tells about already start at an earlier report.
pub fn has_digest_start(snapshot: &Snapshot) -> bool {
    engine_of(&snapshot.server.engine).is_some_and(|engine| engine.has_digest_start(snapshot))
}

/// Lets the counters that a digest tells about start at its previous report. Without a report that can be compared with this
/// one they have no start.
pub fn start_digest_at(snapshot: &mut Snapshot, previous: Option<&Snapshot>) {
    let Some(engine) = engine_of(&snapshot.server.engine) else { return };
    let previous = previous.filter(|previous| previous.report_comparison(snapshot).allows_comparison());
    engine.start_digest(snapshot, previous);
}

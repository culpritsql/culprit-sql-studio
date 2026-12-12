//! One previous query-global compiler read, never a sum over runtime-population reports.
use super::*;

const MAX_BASELINE_READS: usize = 32;

pub(crate) fn apply(
    dir: &Path,
    snapshot: &mut culprit_core::SnapshotDraft,
    immediate: Option<&culprit_core::SnapshotDraft>,
) {
    apply_scoped(dir, snapshot, immediate, None);
}

pub(super) fn apply_scoped(
    dir: &Path,
    snapshot: &mut culprit_core::SnapshotDraft,
    immediate: Option<&culprit_core::SnapshotDraft>,
    roster: Option<&Roster>,
) {
    if culprit_core::facts::mssql::query_compilation(snapshot).is_none() {
        return;
    }
    if let Some(previous) = immediate.filter(|previous| eligible_snapshot(previous, snapshot))
        && let Some(baseline) = culprit_core::telemetry::compilation_baseline_from_snapshot(previous)
    {
        snapshot.compilations_before = Some(baseline);
        return;
    }
    let Ok(history) = list(dir) else {
        return;
    };
    for summary in history
        .into_iter()
        .filter(|summary| {
            summary.id != snapshot.id
                && summary.workload_population.is_none()
                && predates(&summary.taken_at, &snapshot.taken_at)
        })
        .take(MAX_BASELINE_READS)
    {
        let Ok(previous) =
            super::report_path(dir, &summary.id).and_then(|file| load_snapshot_for_history(&file, roster))
        else {
            continue;
        };
        if !eligible_snapshot(&previous, snapshot) {
            continue;
        }
        if let Some(baseline) = culprit_core::telemetry::compilation_baseline_from_snapshot(&previous) {
            snapshot.compilations_before = Some(baseline);
            return;
        }
    }
    // A retained baseline survives pruning of its original report. Its native authority is rechecked by the view.
}

fn eligible_snapshot(previous: &culprit_core::SnapshotDraft, current: &culprit_core::SnapshotDraft) -> bool {
    previous.id != current.id
        && previous.options.as_ref().is_none_or(|options| options.workload_population.is_none())
        && predates(&previous.taken_at, &current.taken_at)
}

fn predates(before: &str, after: &str) -> bool {
    culprit_core::telemetry::canonical_time(before)
        .ok()
        .zip(culprit_core::telemetry::canonical_time(after).ok())
        .is_some_and(|(before, after)| before < after)
}

#[cfg(test)]
mod tests;

//! Compilation replay tests exercise the production directory reader and the admitted baseline selection.

use super::*;
use culprit_model::Roster;

fn apply(
    dir: &Path,
    snapshot: &mut culprit_core::SnapshotDraft,
    immediate: Option<&culprit_core::SnapshotDraft>,
    roster: &Roster,
) {
    culprit_core::analysis::history::apply_native_baselines(&SavedHistory::new(dir, roster), snapshot, immediate);
}

mod tests;

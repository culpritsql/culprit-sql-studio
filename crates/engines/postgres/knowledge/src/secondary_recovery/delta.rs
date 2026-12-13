//! Compare reader-bound native counters with distinct clocks and a known reset.
use super::{PostgresRecoveryConflictKind, RecoveryConflictChange, RecoveryConflictDeltaGap, point::*};
use culprit_model::{ObservationBounds, ResetMarker, Result};
use culprit_protocol::{CollectionStop, secondary_recovery::RecoveryFocus};

impl<Focus: RecoveryFocus, Conflicts: RecoveryConflicts, Replay: RecoveryReplay>
    PostgresReadableSecondaryRecoveryPoint<Focus, Conflicts, Replay>
{
    pub fn conflict_changes(&self) -> Result<Vec<RecoveryConflictChange>> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        match self.before.as_ref().zip(self.after.as_ref()) {
            Some((before, after)) => after.changes_since(before),
            None => Ok(PostgresRecoveryConflictKind::ALL
                .iter()
                .map(|kind| RecoveryConflictChange::Unavailable {
                    kind: *kind,
                    reason: RecoveryConflictDeltaGap::MissingPoints,
                })
                .collect()),
        }
    }
}
impl<Conflicts: RecoveryConflicts, Replay: RecoveryReplay> PostgresRecoveryEndpoint<Conflicts, Replay> {
    /// Independent native points retain their own clocks; callers keep their original capture provenance.
    pub fn changes_since(&self, before: &Self) -> Result<Vec<RecoveryConflictChange>> {
        if !self.is_valid() || !before.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let (a, b) = (before, self);
        Ok(PostgresRecoveryConflictKind::ALL
            .iter()
            .map(|kind| {
                let observed = || -> std::result::Result<RecoveryConflictChange, RecoveryConflictDeltaGap> {
                    if !ObservationBounds::new(&a.observed_at, &b.observed_at)
                        .is_some_and(|bounds| bounds.has_positive_duration())
                    {
                        return Err(RecoveryConflictDeltaGap::UnorderedClocks);
                    }
                    if a.conflicts.identity() != b.conflicts.identity() {
                        return Err(RecoveryConflictDeltaGap::IncompatibleNativeIdentity);
                    }
                    if a.stats_fetch_consistency != b.stats_fetch_consistency
                        || !matches!(a.stats_fetch_consistency.as_str(), "cache" | "snapshot")
                    {
                        return Err(RecoveryConflictDeltaGap::SnapshotModeUnknown);
                    }
                    let first = counter(a, *kind).ok_or(RecoveryConflictDeltaGap::MissingCounter)?;
                    let last = counter(b, *kind).ok_or(RecoveryConflictDeltaGap::MissingCounter)?;
                    let (ResetMarker::At(left), ResetMarker::At(right)) = (first.reset, last.reset) else {
                        return Err(RecoveryConflictDeltaGap::UnknownReset);
                    };
                    if left != right {
                        return Err(RecoveryConflictDeltaGap::ResetChanged);
                    }
                    let (Some(earlier), Some(later)) = (first.integer_value, last.integer_value) else {
                        return Err(RecoveryConflictDeltaGap::MissingCounter);
                    };
                    let a_count = earlier.parse::<u64>().map_err(|_| RecoveryConflictDeltaGap::MissingCounter)?;
                    let b_count = later.parse::<u64>().map_err(|_| RecoveryConflictDeltaGap::MissingCounter)?;
                    let change = b_count.checked_sub(a_count).ok_or(RecoveryConflictDeltaGap::CounterDecreased)?;
                    Ok(RecoveryConflictChange::Observed {
                        kind: *kind,
                        from: a.observed_at.clone(),
                        until: b.observed_at.clone(),
                        reset_at: left.clone(),
                        before: earlier.to_owned(),
                        after: later.to_owned(),
                        change: change.to_string(),
                    })
                };
                observed().unwrap_or_else(|reason| RecoveryConflictChange::Unavailable { kind: *kind, reason })
            })
            .collect())
    }
}
fn counter<Conflicts: RecoveryConflicts, Replay>(
    endpoint: &PostgresRecoveryEndpoint<Conflicts, Replay>,
    kind: PostgresRecoveryConflictKind,
) -> Option<ConflictCounter<'_>> {
    endpoint.conflicts.counters().find(|counter| {
        counter.native_name == kind.native_name()
            && counter.key == kind.native_name()
            && counter.native_object == "pg_stat_database_conflicts"
    })
}

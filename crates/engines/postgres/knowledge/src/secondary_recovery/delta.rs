//! Compare reader-bound native counters with distinct clocks and a known reset.
use super::{PostgresRecoveryConflictKind, RecoveryConflictChange, RecoveryConflictDeltaGap, point::*};
use culprit_model::{ObservationBounds, ResetMarker, Result};
use culprit_protocol::{
    CollectionStop,
    secondary_recovery::{RecoveryFocus, SecondaryRecoveryPoint},
};

impl<Conflicts: RecoveryConflicts, Replay: RecoveryReplay> PostgresRecoveryEndpoint<Conflicts, Replay> {
    pub fn conflict_changes(
        point: &SecondaryRecoveryPoint<impl RecoveryFocus, Self>,
    ) -> Result<Vec<RecoveryConflictChange>> {
        if !point.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        match point.before.as_ref().zip(point.after.as_ref()) {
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

    /// Independent native points retain their own clocks; callers keep their original capture provenance. Both must come
    /// through one connection: a crash ends it, and clears the counters without a time if nobody ever reset them.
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
                    let reset_at = match (first.reset, last.reset) {
                        (ResetMarker::Generation(_), _) | (_, ResetMarker::Generation(_)) => {
                            return Err(RecoveryConflictDeltaGap::UnknownReset);
                        }
                        (left, right) if left != right => return Err(RecoveryConflictDeltaGap::ResetChanged),
                        // The server has no time for it if nobody ever reset them.
                        (same, _) => same.at().map(str::to_owned),
                    };
                    let (Some(earlier), Some(later)) = (first.integer_value, last.integer_value) else {
                        return Err(RecoveryConflictDeltaGap::MissingCounter);
                    };
                    let change = later.checked_sub(earlier).ok_or(RecoveryConflictDeltaGap::CounterDecreased)?;
                    Ok(RecoveryConflictChange::Observed {
                        kind: *kind,
                        from: a.observed_at.clone(),
                        until: b.observed_at.clone(),
                        reset_at,
                        before: earlier.to_string(),
                        after: later.to_string(),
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

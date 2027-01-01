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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secondary_recovery::RecoveryEndpoint;
    use culprit_model::native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet};
    use culprit_model::replication::NativeReplicationSample;
    use culprit_model::{MeasurementScope, NativeIdentity, runtime_measurement::MeasurementValue};

    fn endpoint(second: u32, count: u64, reset: &ResetMarker) -> RecoveryEndpoint {
        const STARTED: &str = "2026-11-14T00:00:00.000000000Z";
        let set = |identity, scope, properties: &[(&str, &str)]| NativeCounterSet {
            identity,
            scope,
            counters: vec![],
            ratios: vec![],
            ratio_gaps: vec![],
            properties: properties.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect(),
        };
        let conflicts = NativeIdentity::new("pg_stat_database_conflicts")
            .qualified("dbid", "16384")
            .qualified("postmaster_started_at", STARTED);
        let mut conflicts = set(conflicts, MeasurementScope::Database, &[]);
        conflicts.counters.extend(PostgresRecoveryConflictKind::ALL.iter().map(|kind| NativeCounterSample {
            key: kind.native_name().into(),
            native_name: kind.native_name().into(),
            native_object: "pg_stat_database_conflicts".into(),
            native_type: None,
            native_instance: None,
            value: MeasurementValue::count(count),
            unit: CounterUnit::Count,
            nature: CounterNature::Cumulative,
            scope: MeasurementScope::Database,
            reset: reset.clone(),
        }));
        let standby = [
            ("server_version_num", "180000"),
            ("kind", "standby"),
            ("read_standby", "true"),
            ("read_database_oid", "16384"),
        ];
        let standby = set(NativeIdentity::new("pg_recovery"), MeasurementScope::Server, &standby);
        RecoveryEndpoint {
            observed_at: format!("2026-11-15T08:00:0{second}Z"),
            database_oid: "16384".into(),
            postmaster_started_at: STARTED.into(),
            stats_fetch_consistency: "cache".into(),
            conflicts,
            replay: Box::new(NativeReplicationSample::new(standby).unwrap()),
            processes: vec![],
            processes_limited: false,
        }
    }

    #[test]
    fn counters_are_compared_only_between_the_same_resets() {
        let never = ResetMarker::Unknown;
        let [first, second] = ["2026-11-14T10:00:00Z", "2026-11-15T07:59:00Z"].map(|at| ResetMarker::At(at.into()));
        let changes = |before, after| endpoint(4, 9, after).changes_since(&endpoint(3, 7, before)).unwrap();
        for same in [&never, &first] {
            let all = changes(same, same);
            assert_eq!(all.len(), PostgresRecoveryConflictKind::ALL.len());
            for found in all {
                let RecoveryConflictChange::Observed { reset_at, change, .. } = found else { panic!("{found:?}") };
                assert_eq!((reset_at.as_deref(), change.as_str()), (same.at(), "2"));
            }
        }
        for (before, after) in [(&first, &second), (&never, &first), (&first, &never)] {
            let all = changes(before, after);
            assert_eq!(all.len(), PostgresRecoveryConflictKind::ALL.len());
            for found in all {
                let RecoveryConflictChange::Unavailable { reason, .. } = found else { panic!("{found:?}") };
                assert_eq!(reason, RecoveryConflictDeltaGap::ResetChanged, "{before:?} {after:?}");
            }
        }
    }
}

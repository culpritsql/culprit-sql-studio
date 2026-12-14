//! PostgreSQL setting and counter qualification.

use culprit_model::{Severity, catalog::TableStat, finding::Confidence, format, t};

use super::{Verdict, Words};

const MIB: f64 = 1024.0 * 1024.0;

pub struct CheckpointPressure<'a> {
    pub requested_percent: f64,
    pub total: f64,
    pub current: Option<&'a str>,
    pub proposed: String,
}

pub fn checkpoint_pressure(
    requested_percent: Option<f64>,
    total: Option<f64>,
    storage_applies_wal: bool,
    current: Option<&str>,
    current_bytes: Option<f64>,
) -> Option<CheckpointPressure<'_>> {
    let (requested_percent, total) = requested_percent.zip(total)?;
    if storage_applies_wal || !(30.0..=100.0).contains(&requested_percent) || !total.is_finite() || total < 10.0 {
        return None;
    }
    let proposed_mb = current_bytes.map_or(8192.0, |bytes| (bytes * 2.0 / MIB).max(8192.0));
    let proposed = if proposed_mb % 1024.0 == 0.0 {
        format!("{:.0}GB", proposed_mb / 1024.0)
    } else {
        format!("{proposed_mb:.0}MB")
    };
    Some(CheckpointPressure { requested_percent, total, current, proposed })
}

impl CheckpointPressure<'_> {
    pub fn verdict(&self) -> Verdict {
        Verdict::improve(Severity::Low, Confidence::Medium)
    }

    pub fn words(&self) -> Words {
        let percent = format!("{:.0}", self.requested_percent);
        let summary = [
            t!(
                "check.checkpoint_pressure.summary.requested",
                requested = format::count(self.total * self.requested_percent / 100.0),
                total = format::count(self.total)
            ),
            match self.current {
                Some(size) => t!("check.checkpoint_pressure.summary.causes_at", size = size),
                None => t!("check.checkpoint_pressure.summary.causes"),
            },
            t!("check.checkpoint_pressure.summary.not_proof"),
        ]
        .join(" ");
        Words { title: t!("check.checkpoint_pressure.title", percent = &percent), summary }
    }
}

pub fn inherits_expensive_autovacuum_scale(table: &TableStat, factor: Option<f64>) -> bool {
    factor.is_some_and(f64::is_finite)
        && table.rows.is_some_and(f64::is_finite)
        && crate::autovacuum::server_scale_applies(table, factor)
}

pub fn shared_buffers(shared: Option<f64>, data: f64, managed: bool, measured_slow_storage: bool) -> Option<Verdict> {
    (!managed
        && data.is_finite()
        && data >= 2048.0 * MIB
        && shared.is_some_and(|bytes| (0.0..=128.0 * MIB).contains(&bytes)))
    .then(|| Verdict::improve(if measured_slow_storage { Severity::Medium } else { Severity::Low }, Confidence::Medium))
}

pub fn wal_buffers(full_per_day: Option<f64>, size: Option<f64>) -> Option<Verdict> {
    (full_per_day.is_some_and(|rate| rate.is_finite() && rate >= 24_000.0)
        && size.is_none_or(|bytes| bytes < 64.0 * MIB))
    .then(|| Verdict::improve(Severity::Low, Confidence::Medium))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoints_leave_managed_storage_and_unknown_counters_unassessed() {
        assert!(checkpoint_pressure(Some(50.0), Some(20.0), true, None, None).is_none());
        assert!(checkpoint_pressure(Some(50.0), None, false, None, None).is_none());
        let case = checkpoint_pressure(Some(50.0), Some(20.0), false, None, None).unwrap();
        assert_eq!(case.verdict().confidence, Confidence::Medium);
        assert_eq!(case.proposed, "8GB");
    }
}

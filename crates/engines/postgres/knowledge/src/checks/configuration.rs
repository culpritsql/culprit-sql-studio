//! PostgreSQL setting and counter qualification.

use culprit_model::{
    Severity,
    catalog::{Setting, TableStat},
    finding::Confidence,
    format, t,
};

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisabledSetting {
    IoTiming,
    Autovacuum,
    Statements,
}

pub fn disabled_settings(settings: &[Setting], qualified_autovacuum: Option<bool>) -> Vec<DisabledSetting> {
    let observed_off = |name| {
        Setting::named(settings, name).is_some_and(|setting| {
            matches!(setting.value.trim().to_ascii_lowercase().as_str(), "off" | "false" | "no" | "0")
        })
    };
    let mut cases = Vec::new();
    if observed_off("track_io_timing") {
        cases.push(DisabledSetting::IoTiming);
    }
    if qualified_autovacuum == Some(false) {
        cases.push(DisabledSetting::Autovacuum);
    }
    if Setting::named(settings, "pg_stat_statements.track")
        .is_some_and(|setting| setting.value.eq_ignore_ascii_case("none"))
    {
        cases.push(DisabledSetting::Statements);
    }
    cases
}

impl DisabledSetting {
    pub fn verdict(self) -> Verdict {
        let severity = match self {
            Self::IoTiming => Severity::Low,
            Self::Autovacuum => Severity::High,
            Self::Statements => Severity::Medium,
        };
        Verdict::improve(severity, Confidence::High)
    }

    pub fn words(self) -> Words {
        match self {
            Self::IoTiming => Words {
                title: t!("check.config.track_io_timing.title"),
                summary: t!("check.config.track_io_timing.summary"),
            },
            Self::Autovacuum => {
                Words { title: t!("check.config.autovacuum.title"), summary: t!("check.config.autovacuum.summary") }
            }
            Self::Statements => Words {
                title: t!("check.config.statements_track.title"),
                summary: t!("check.config.statements_track.summary"),
            },
        }
    }
}

pub fn inherits_expensive_autovacuum_scale(table: &TableStat, factor: Option<f64>) -> bool {
    factor.is_some_and(|factor| factor.is_finite() && factor >= 0.2)
        && table.rows.is_some_and(|rows| {
            rows.is_finite()
                && rows >= 10_000_000.0
                && (table.updates.is_none() && table.deletes.is_none()
                    || table.updates.unwrap_or(0.0) + table.deletes.unwrap_or(0.0) >= rows * 0.01)
        })
        && table.storage.as_ref().is_none_or(|storage| {
            storage.option("autovacuum_vacuum_scale_factor").is_none() && !storage.autovacuum_off()
        })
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

/// A qualified same-generation delta can supersede an older lifetime count.
pub struct EvictionDelta {
    pub new_rounds: f64,
    pub days: f64,
}

pub struct Evictions {
    pub per_round: f64,
    pub entries: f64,
    pub per_day: Option<f64>,
    pub since_reset: Option<f64>,
    pub verdict: Verdict,
}

pub fn evictions(
    rounds: f64,
    limit: Option<f64>,
    default_limit: Option<f64>,
    local_entries: Option<f64>,
    epoch_hours: Option<f64>,
    since: Option<EvictionDelta>,
) -> Option<Evictions> {
    if !rounds.is_finite() || rounds <= 0.0 {
        return None;
    }
    let limit = limit.filter(|limit| limit.is_finite() && *limit > 0.0);
    let raised_from = default_limit
        .zip(limit)
        .filter(|(default, limit)| default.is_finite() && *default > 0.0 && default < limit)
        .map(|(default, _)| default);
    let per_round = raised_from.or(limit).map_or(10.0, |room| (room * 0.05).floor().max(10.0).min(room));
    let entries = rounds * per_round;
    let all = epoch_hours.filter(|hours| hours.is_finite() && *hours >= 1.0).map(|hours| entries / hours * 24.0);
    let since = since.filter(|delta| {
        delta.days.is_finite() && delta.days >= 1.0 / 24.0 && delta.new_rounds.is_finite() && delta.new_rounds >= 0.0
    });
    let new_rate =
        since.as_ref().filter(|delta| delta.new_rounds > 0.0).map(|delta| delta.new_rounds * per_round / delta.days);
    let over_scans = since.as_ref().is_some_and(|delta| delta.new_rounds > 0.0 && delta.days >= 20.0 / 24.0);
    let per_day = if over_scans { new_rate } else { all };
    let room = raised_from.zip(limit).map_or(0.0, |(default, limit)| limit - default);
    let fill_days = if room <= 0.0 { 0.0 } else { per_day.filter(|rate| *rate > 0.0).map_or(7.0, |rate| room / rate) };
    if since.as_ref().is_some_and(|delta| delta.new_rounds == 0.0 && delta.days >= fill_days.clamp(20.0 / 24.0, 7.0)) {
        return None;
    }
    let fills = local_entries.zip(limit).is_some_and(|(local, limit)| local * 4.0 > limit);
    let losing = new_rate
        .map_or_else(|| raised_from.is_none() && per_day.is_some_and(|rate| rate >= 1000.0), |rate| rate >= 1000.0);
    Some(Evictions {
        per_round,
        entries,
        per_day,
        since_reset: if over_scans { all } else { None },
        verdict: Verdict::improve(if fills && losing { Severity::Medium } else { Severity::Low }, Confidence::Medium),
    })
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

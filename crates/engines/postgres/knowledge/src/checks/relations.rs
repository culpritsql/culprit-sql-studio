//! Table maintenance decisions. Callers qualify the source and pass only the measured inputs.

use culprit_model::{
    Severity,
    catalog::{ColumnInfo, TableStat},
    finding::{Actionability, Confidence},
    format, t,
};

use super::{Verdict, Words};

const MILLION: f64 = 1_000_000.0;
const MIB: f64 = 1024.0 * 1024.0;
const GIB: f64 = 1024.0 * MIB;

#[derive(Clone, Copy)]
pub struct FreezeRisk {
    pub age: f64,
    pub observed_threshold: Option<f64>,
    pub severity: Severity,
}

pub fn xid_age(
    database_age: Option<f64>,
    oldest_table_age: Option<f64>,
    configured_age: Option<f64>,
) -> Option<FreezeRisk> {
    freeze_risk(database_age.or(oldest_table_age)?, configured_age, 500.0 * MILLION)
}

pub fn multixact_age(age: f64, configured_age: Option<f64>) -> Option<FreezeRisk> {
    freeze_risk(age, configured_age, 800.0 * MILLION)
}

fn freeze_risk(age: f64, configured_age: Option<f64>, default_trigger: f64) -> Option<FreezeRisk> {
    let configured_age = configured_age.filter(|v| v.is_finite() && *v > 0.0);
    let threshold =
        configured_age.map(|v| (v * 2.0).max(500.0 * MILLION)).unwrap_or(default_trigger).min(1_200.0 * MILLION);
    (age.is_finite() && age >= threshold).then_some(FreezeRisk {
        age,
        observed_threshold: configured_age.filter(|limit| age >= *limit),
        severity: if age >= 1_200.0 * MILLION { Severity::High } else { Severity::Medium },
    })
}

impl FreezeRisk {
    pub fn verdict(self) -> Verdict {
        Verdict { severity: self.severity, confidence: Confidence::High, actionability: Actionability::NeedsAttention }
    }

    pub fn xid_words(self, cleanup_holder: Option<&str>) -> Words {
        let wraparound = 2_000.0 * MILLION;
        let mut summary = vec![t!("check.xid_age.summary.age", age = format::count(self.age))];
        if let Some(maximum) = self.observed_threshold {
            summary.push(t!(
                "check.xid_age.summary.freeze_max",
                freeze_max = format::count(maximum),
                times = format!("{:.1}", self.age / maximum.max(1.0))
            ));
        }
        if let Some(holder) = cleanup_holder {
            summary.push(t!("check.xid_age.summary.holder", holder = holder));
        }
        summary
            .push(t!("check.xid_age.summary.wraparound", remaining = format::count((wraparound - self.age).max(0.0))));
        Words {
            title: t!("check.xid_age.title", share = format::percent(self.age / wraparound)),
            summary: summary.join(" "),
        }
    }

    pub fn multixact_words(self, subject: &str) -> Words {
        Words {
            title: t!("check.multixact_age.title", age = format::count(self.age), subject = subject),
            summary: t!("check.multixact_age.summary"),
        }
    }
}

pub struct ColdUpdates {
    pub updates: f64,
    pub hot: f64,
    pub indexes: usize,
    pub fillfactor: f64,
    pub moved: Option<f64>,
    pub verdict: Verdict,
}

pub fn cold_updates(table: &TableStat, indexes: usize, foreign_keys: usize) -> Option<ColdUpdates> {
    let updates = table.updates.filter(|n| n.is_finite() && *n >= 10_000.0)?;
    let storage = table.storage.as_ref()?;
    let hot = storage.hot_updates.filter(|n| n.is_finite() && *n >= 0.0 && *n / updates < 0.5)?;
    if indexes == 0 {
        return None;
    }
    let cold = updates - hot;
    let moved = storage.new_page_updates.filter(|n| n.is_finite() && *n >= 0.0).map(|n| (n / cold).min(1.0));
    let rate = storage.counter_hours.filter(|h| h.is_finite() && *h >= 1.0).map(|h| cold / h * 24.0);
    let threshold = if foreign_keys == 0 { MILLION } else { MILLION / 10.0 };
    let severity = if rate.is_some_and(|n| n >= threshold) { Severity::Medium } else { Severity::Low };
    let confidence = if moved.is_some() { Confidence::High } else { Confidence::Medium };
    Some(ColdUpdates {
        updates,
        hot,
        indexes,
        fillfactor: storage.fillfactor.unwrap_or(100.0),
        moved,
        verdict: Verdict::improve(severity, confidence),
    })
}

impl ColdUpdates {
    pub fn words(&self, table: &str, references: usize, children: &[String]) -> Words {
        let ratio = format::percent(self.hot / self.updates);
        let fillfactor = format!("{:.0}", self.fillfactor);
        let updates = format::count(self.updates);
        let (title, first) = if self.hot < 1.0 {
            (
                t!("check.hot_updates.title.none", table = table),
                t!("check.hot_updates.summary.none_hot", table = table, updates = &updates, indexes = self.indexes),
            )
        } else {
            (
                t!("check.hot_updates.title.some", share = &ratio, table = table),
                t!(
                    "check.hot_updates.summary.some_hot",
                    cold = format::count(self.updates - self.hot),
                    table = table,
                    updates = &updates,
                    indexes = self.indexes
                ),
            )
        };
        let reason = match self.moved {
            Some(moved) if moved >= 0.5 => {
                t!("check.hot_updates.summary.pages_full", share = format::percent(moved), fillfactor = &fillfactor)
            }
            Some(moved) => t!("check.hot_updates.summary.indexed_column", share = format::percent(moved)),
            None => t!("check.hot_updates.summary.either", fillfactor = &fillfactor),
        };
        let mut summary = vec![first, reason];
        if references > 0 {
            summary.push(t!(
                "check.hot_updates.summary.referenced",
                fks = references,
                children = format::list(children),
                table = table,
                tables = children.len()
            ));
        }
        Words { title, summary: summary.join(" ") }
    }
}

pub struct Bloat {
    pub bytes: f64,
    pub share: f64,
    pub size: f64,
    pub explaining_dead_share: Option<f64>,
    pub verdict: Verdict,
}

pub fn bloat(
    bytes: Option<f64>,
    heap_size: Option<f64>,
    dead_share: Option<f64>,
    dead_explains_bloat: f64,
) -> Option<Bloat> {
    let bytes = bytes.filter(|v| v.is_finite() && *v >= 100.0 * MIB)?;
    let size = heap_size.filter(|v| v.is_finite() && *v > 0.0)?;
    let share = (bytes / size).min(1.0);
    if share < 0.4 && !(bytes >= GIB && share >= 0.3) {
        return None;
    }
    let explaining_dead_share = dead_share.filter(|v| v.is_finite() && *v >= share * dead_explains_bloat);
    let severity = if bytes >= GIB && explaining_dead_share.is_none() { Severity::Medium } else { Severity::Low };
    Some(Bloat { bytes, share, size, explaining_dead_share, verdict: Verdict::improve(severity, Confidence::Medium) })
}

impl Bloat {
    pub fn words(&self, table: &str) -> Words {
        let title = t!(
            "check.table_bloat.title",
            table = table,
            share = format::percent(self.share),
            bloat = format::bytes(self.bytes)
        );
        let mut summary = vec![t!(
            "check.table_bloat.summary.estimate",
            table = table,
            needed = format::bytes((self.size - self.bytes).max(0.0)),
            size = format::bytes(self.size)
        )];
        if let Some(dead) = self.explaining_dead_share {
            summary.push(t!("check.table_bloat.summary.dead", share = format::percent(dead)));
        }
        Words { title, summary: summary.join(" ") }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum BacklogCause {
    Off,
    HolderObserved,
    RecentVacuum,
    Behind(f64),
}

pub struct DeadRows {
    pub live: f64,
    pub dead: f64,
    pub share: f64,
    pub cause: BacklogCause,
    pub verdict: Verdict,
}

/// The native trigger and the presence of a data cleanup horizon must already be qualified.
pub fn dead_rows(
    live: Option<f64>,
    dead: Option<f64>,
    trigger: Option<f64>,
    margin: f64,
    cleanup_holder: bool,
    hours_since_vacuum: Option<f64>,
    table_disabled: bool,
) -> Option<DeadRows> {
    let live = live.filter(|value| value.is_finite() && *value >= 0.0)?;
    let dead = dead.filter(|value| value.is_finite() && *value >= 10_000.0)?;
    let limit = trigger.map_or(live * 0.2, |value| value * margin);
    if !limit.is_finite() || dead < limit {
        return None;
    }
    let share = dead / (live + dead).max(1.0);
    let cause = match trigger {
        None => BacklogCause::Off,
        Some(_) if cleanup_holder => BacklogCause::HolderObserved,
        Some(_) if hours_since_vacuum.is_some_and(|hours| (0.0..1.0).contains(&hours)) => BacklogCause::RecentVacuum,
        Some(trigger) => BacklogCause::Behind(trigger),
    };
    let severity = if table_disabled {
        Severity::High
    } else if share >= 0.5 && dead >= MILLION {
        Severity::Medium
    } else {
        Severity::Low
    };
    Some(DeadRows { live, dead, share, cause, verdict: Verdict::improve(severity, Confidence::High) })
}

pub enum VacuumClock<'a> {
    DaysAgo(f64),
    RecordedDate(&'a str),
    Never,
}

impl DeadRows {
    pub fn words(&self, table: &TableStat, holder_phrase: &str, clock: VacuumClock<'_>) -> Words {
        let title = t!("check.dead_rows.title", share = format::percent(self.share), table = &table.name);
        let observation = t!(
            "check.dead_rows.summary.dead",
            table = table.qualified(),
            dead = format::count(self.dead),
            live = format::count(self.live)
        );
        let cause = match self.cause {
            BacklogCause::Off => t!("check.dead_rows.summary.off"),
            BacklogCause::HolderObserved => t!("check.dead_rows.summary.held", holder = holder_phrase),
            BacklogCause::RecentVacuum => t!("check.dead_rows.summary.recent_vacuum"),
            BacklogCause::Behind(trigger) => t!(
                "check.dead_rows.summary.behind",
                trigger = format::count(trigger),
                times = format!("{:.1}", self.dead / trigger.max(1.0))
            ),
        };
        let clock = match clock {
            VacuumClock::DaysAgo(days) => {
                t!("check.dead_rows.summary.vacuumed_ago", ago = format::duration(days * 86_400_000.0))
            }
            VacuumClock::RecordedDate(date) => t!("check.dead_rows.summary.vacuumed_on", date = date),
            VacuumClock::Never => t!("check.dead_rows.summary.never_vacuumed"),
        };
        Words { title, summary: [observation, cause, clock].join(" ") }
    }
}

pub struct VacuumScale {
    pub live: f64,
    pub dead: f64,
    pub factor: f64,
    pub trigger: f64,
}

pub fn vacuum_scale(
    table: &TableStat,
    trigger: Option<f64>,
    effective_scale: Option<f64>,
    server_scale: Option<f64>,
    backlog_reported: bool,
) -> Option<VacuumScale> {
    let live = table.rows.filter(|rows| rows.is_finite() && *rows >= 5.0 * MILLION)?;
    let dead = table.dead_rows.unwrap_or(0.0);
    let churn = table.updates.unwrap_or(0.0) + table.deletes.unwrap_or(0.0);
    if table.partition_of.is_some()
        || backlog_reported
        || (dead < 100_000.0 && churn < 250_000.0)
        || super::inherits_expensive_autovacuum_scale(table, server_scale)
    {
        return None;
    }
    let trigger = trigger.filter(|trigger| trigger.is_finite() && *trigger >= 500_000.0)?;
    let factor = effective_scale.unwrap_or(0.2);
    (factor.is_finite() && factor >= 0.1).then_some(VacuumScale { live, dead, factor, trigger })
}

impl VacuumScale {
    pub fn verdict(&self) -> Verdict {
        Verdict::improve(Severity::Low, Confidence::High)
    }

    pub fn words(&self, table: &TableStat) -> Words {
        Words {
            title: t!(
                "check.dead_rows.scale_factor.title",
                table = &table.name,
                live = format::count(self.live),
                trigger = format::count(self.trigger)
            ),
            summary: t!(
                "check.dead_rows.scale_factor.summary",
                table = table.qualified(),
                live = format::count(self.live),
                dead = format::count(self.dead),
                factor = format::percent(self.factor),
                trigger = format::count(self.trigger)
            ),
        }
    }
}

pub struct DisabledAutovacuum<'a> {
    pub option: &'a str,
    pub toast: bool,
    pub verdict: Verdict,
}

pub fn disabled_autovacuum(table: &TableStat, backlog_already_reported: bool) -> Option<DisabledAutovacuum<'_>> {
    let (option, toast) = table.storage.as_ref()?.options.iter().find_map(|option| {
        let (key, value) = option.split_once('=')?;
        let key = key.trim();
        let toast = key.eq_ignore_ascii_case("toast.autovacuum_enabled");
        let main = key.eq_ignore_ascii_case("autovacuum_enabled") && !backlog_already_reported;
        ((toast || main) && matches!(value.trim().to_ascii_lowercase().as_str(), "false" | "off" | "no" | "0"))
            .then_some((option.as_str(), toast))
    })?;
    let severe = table.dead_rows.is_some_and(|dead| dead >= 10_000.0)
        || table.rows.is_some_and(|rows| rows >= 100_000.0)
        || table.xid_age.is_some_and(|age| age >= 50.0 * MILLION);
    Some(DisabledAutovacuum {
        option,
        toast,
        verdict: Verdict {
            severity: if severe { Severity::High } else { Severity::Medium },
            confidence: Confidence::High,
            actionability: Actionability::NeedsAttention,
        },
    })
}

impl DisabledAutovacuum<'_> {
    pub fn words(&self, table: &TableStat) -> Words {
        let param = if self.toast { "toast.autovacuum_enabled" } else { "autovacuum_enabled" };
        let title = t!("check.dead_rows.disabled.title", table = &table.name, param = param);
        let name = table.qualified();
        let summary = if self.toast {
            t!("check.dead_rows.disabled.summary_toast", table = name, option = self.option, param = param)
        } else {
            t!(
                "check.dead_rows.disabled.summary",
                table = name,
                option = self.option,
                param = param,
                name = &table.name
            )
        };
        Words { title, summary }
    }
}

pub fn stale_table(rows: Option<f64>, modifications: Option<f64>, trigger: Option<f64>, margin: f64) -> bool {
    rows.zip(modifications).is_some_and(|(rows, modifications)| {
        rows.is_finite()
            && modifications.is_finite()
            && rows >= 10_000.0
            && modifications >= (rows * 0.2).max(10_000.0).max(trigger.map_or(0.0, |value| value * margin))
    })
}

pub fn json_columns<'a>(table: &TableStat, rows: Option<f64>, columns: &'a [ColumnInfo]) -> Vec<&'a str> {
    if table.partition_of.is_some() || !rows.is_some_and(|rows| rows.is_finite() && rows >= 100_000.0) {
        return vec![];
    }
    columns
        .iter()
        .filter(|column| {
            column.schema.eq_ignore_ascii_case(&table.schema)
                && column.table.eq_ignore_ascii_case(&table.name)
                && column.data_type.trim().eq_ignore_ascii_case("json")
        })
        .map(|column| column.name.as_str())
        .collect()
}

pub fn json_words(table: &TableStat, rows: f64, columns: &[&str]) -> Words {
    Words {
        title: t!(
            "check.large_rows.json.title",
            table = &table.name,
            columns = columns.join(", "),
            rows = format::count(rows)
        ),
        summary: t!(
            "check.large_rows.json.summary",
            table = table.qualified(),
            rows = format::count(rows),
            columns = columns.join("`, `")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freeze_verdicts_use_their_own_thresholds() {
        assert!(multixact_age(700.0 * MILLION, None).is_none());
        assert_eq!(multixact_age(800.0 * MILLION, None).unwrap().verdict().severity, Severity::Medium);
        assert!(xid_age(Some(0.0), Some(1_300.0 * MILLION), None).is_none());
        assert_eq!(xid_age(None, Some(1_300.0 * MILLION), None).unwrap().verdict().severity, Severity::High);
    }

    #[test]
    fn missing_dead_rows_and_statistics_stay_unassessed() {
        assert!(dead_rows(Some(100_000.0), None, Some(4_000.0), 2.0, false, None, false).is_none());
        let backlog = dead_rows(Some(100_000.0), Some(30_000.0), Some(10_000.0), 2.0, true, Some(0.1), false).unwrap();
        assert_eq!(backlog.cause, BacklogCause::HolderObserved);
        assert!(!stale_table(Some(100_000.0), None, None, 2.0));
        assert!(stale_table(Some(100_000.0), Some(25_000.0), None, 2.0));
    }
}

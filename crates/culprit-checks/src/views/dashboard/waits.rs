//! Portable waits dashboard tile.

use super::evidence::DashboardReadings;
use culprit_check_kit::wait_policy::DashboardWaitPolicy;
use culprit_model::{
    Capability, WaitScope, WorkloadKind, catalog_key, format, t,
    wait_categories::category_gist_in,
    waits::{WaitCategory, WaitClass, WaitsReport},
    workload::RATE_MIN_HOURS,
};

use super::family_in;
use culprit_model::reports::dashboard::{ItemKind, MetricFormat, Tile, TileItem, TileKey, TileMetric, TileStatus};

/// Waiting of `ms` is a real amount over the stretch the report covers: about a minute a day, over at least an hour of
/// it. A sample taken just now needs a second of waiting in it.
fn material(workload_hours: Option<f64>, uptime_hours: Option<f64>, scope: WaitScope, ms: f64) -> bool {
    let hours = match scope {
        WaitScope::Window | WaitScope::Statements => workload_hours,
        WaitScope::SinceStartup => uptime_hours,
        WaitScope::Sampled => return ms >= 1_000.0,
    };
    hours.filter(|h| *h >= RATE_MIN_HOURS).is_some_and(|h| ms / h * 24.0 >= 60_000.0)
}

const MAX_WAIT_ITEMS: usize = 6;
const SECONDARY_CATEGORY_SHARE: f64 = 0.05;
const CONTENDED_SHARE: f64 = 0.25;

fn sampled_activity(activity: &culprit_model::waits::ActivityReport) -> Tile {
    let p = &activity.period;
    let takeaway = activity.categories.first().map_or_else(
        || t!("view.dashboard.waits.activity_none"),
        |c| t!("view.dashboard.waits.activity_share", category = &c.label, share = format::percent(c.share)),
    );
    let mut tile = Tile::new(TileKey::Waits, TileStatus::Info, takeaway);
    tile.title = t!("view.dashboard.waits.activity_title");
    let sample = |at: Option<&str>| at.map_or_else(|| t!("view.dashboard.unavailable"), str::to_string);
    let mut detail = vec![t!(
        "view.dashboard.waits.activity_period",
        source = &p.source,
        first = sample(p.first_sample.as_deref()),
        last = sample(p.last_sample.as_deref())
    )];
    if p.partial {
        detail.push(t!("view.dashboard.waits.partial"));
    }
    detail.push(t!("view.dashboard.waits.activity_scope"));
    tile.detail = Some(detail.join(" "));
    tile.metrics = vec![
        TileMetric::measured(
            "observations",
            catalog_key!("view.dashboard.waits.metric.observations"),
            Some(p.observations),
            MetricFormat::Count,
        ),
        TileMetric::measured(
            "sample-weight",
            catalog_key!("view.dashboard.waits.metric.sample_weight"),
            Some(p.weighted_observations),
            MetricFormat::Count,
        ),
    ];
    tile.items = activity
        .categories
        .iter()
        .take(MAX_WAIT_ITEMS)
        .map(|c| {
            let mut item = TileItem::new(ItemKind::Wait, c.key.key(), c.label.clone());
            item.share = Some(c.share);
            item.value = Some(t!("view.dashboard.waits.of_sample_weight", share = format::percent(c.share)));
            item
        })
        .collect();
    tile
}

fn lock_duration(r: &WaitsReport, top: &WaitCategory, takeaway: String) -> Tile {
    let mut tile = Tile::new(TileKey::Waits, TileStatus::Info, takeaway);
    tile.detail = top.detail.clone();
    tile.metrics = vec![TileMetric::measured(
        "total",
        catalog_key!("view.dashboard.waits.metric.lock_time"),
        r.total_ms,
        MetricFormat::Duration,
    )];
    tile.items = r
        .categories
        .iter()
        .take(MAX_WAIT_ITEMS)
        .map(|c| {
            let mut item = TileItem::new(ItemKind::Wait, c.key.key(), c.label.clone());
            item.value = Some(format::duration(c.wait_ms));
            item.query_id = c.queries.first().map(|q| q.id.clone());
            item
        })
        .collect();
    tile
}

fn category_summary<'a>(r: &'a WaitsReport, top: &'a WaitCategory, family: &str) -> (&'a WaitCategory, String) {
    let named = r.categories.iter().find(|c| c.key != WaitClass::Other);
    let takeaway = if top.key == WaitClass::Other {
        match named {
            Some(c) => t!(
                "view.dashboard.waits.partly_named",
                category = &c.label,
                share = format::percent(c.share),
                other = format::percent(top.share),
                family = family
            ),
            None => t!("view.dashboard.waits.unnamed", family = family),
        }
    } else {
        match r.categories.get(1).filter(|c| c.share >= SECONDARY_CATEGORY_SHARE) {
            Some(next) => t!(
                "view.dashboard.waits.most_then",
                top = in_sentence(top.key),
                top_share = format::percent(top.share),
                next = in_sentence(next.key),
                next_share = format::percent(next.share)
            ),
            None => {
                t!("view.dashboard.waits.most", top = in_sentence(top.key), top_share = format::percent(top.share))
            }
        }
    };

    let lead = if top.key == WaitClass::Other { named.unwrap_or(top) } else { top };
    (lead, takeaway)
}

impl DashboardReadings<'_> {
    fn missing_waits(&self) -> Tile {
        let profile = self.access.profile();
        let family = family_in(self.server, profile);
        let missing_reason = |capability| self.server.missing.iter().find(|row| row.capability == capability);
        let mut tile = match self.wait_policy {
            DashboardWaitPolicy::Unavailable { explanation, source } => {
                let mut tile =
                    Tile::new(TileKey::Waits, TileStatus::Unavailable, culprit_model::i18n::t(explanation, &[]));
                tile.detail = source.and_then(|name| culprit_model::coverage::source_problem(self.sources, &[name]));
                tile
            }
            DashboardWaitPolicy::SampledSessions { missing, .. } => missing(self.server, profile, self.settings),
            DashboardWaitPolicy::InstrumentedWaits { .. } => {
                match missing_reason(Capability::PerformanceSchema).or_else(|| missing_reason(Capability::WaitStats)) {
                    Some(m) => {
                        let mut tile = Tile::new(
                            TileKey::Waits,
                            TileStatus::Unavailable,
                            t!("view.dashboard.waits.not_counting", family = family, reason = m.reason.clone()),
                        );
                        tile.detail = m.fix.as_ref().map(ToString::to_string);
                        tile
                    }
                    None => Tile::new(
                        TileKey::Waits,
                        TileStatus::Unavailable,
                        t!("view.dashboard.waits.none_recorded", family = family),
                    ),
                }
            }
            DashboardWaitPolicy::WaitCounters { .. } => match missing_reason(Capability::WaitStats) {
                Some(m) => {
                    let mut tile = Tile::new(
                        TileKey::Waits,
                        TileStatus::Unavailable,
                        t!("view.dashboard.waits.unreadable", reason = m.reason.clone()),
                    );
                    tile.detail = m.fix.as_ref().map(ToString::to_string);
                    tile
                }
                None => Tile::new(TileKey::Waits, TileStatus::Unavailable, t!("view.dashboard.waits.none")),
            },
        };
        if tile.detail.is_none() && profile.abilities().sessions {
            tile.detail = Some(t!("view.dashboard.waits.sample_instead"));
        }
        tile
    }

    fn shared_since_startup(&self, scope: WaitScope) -> bool {
        scope == WaitScope::SinceStartup
            && self.access.profile().abilities().sessions
            && !matches!(self.wait_policy, DashboardWaitPolicy::WaitCounters { database_only } if database_only(self.server))
    }

    pub fn waits<P, C, V, W>(
        &self,
        report: Option<&WaitsReport>,
        workload: Option<&culprit_model::workload::Workload<P, C, V, W>>,
    ) -> Tile {
        let Some(report) = report else {
            return self.missing_waits();
        };
        let profile = self.access.profile();
        if let Some(activity) = report.activity.as_ref() {
            return sampled_activity(activity);
        }
        let r = report;
        let Some(top) = r.categories.first() else {
            return self.missing_waits();
        };
        if r.scope == WaitScope::Statements
            && workload.and_then(|w| w.kind()) == Some(WorkloadKind::SlowLog)
            && let DashboardWaitPolicy::InstrumentedWaits { slow_log_locks } = self.wait_policy
        {
            let Some(total) = r.total_ms else { return self.missing_waits() };
            return lock_duration(r, top, slow_log_locks(family_in(self.server, profile), total));
        }
        let (lead, takeaway) = category_summary(r, top, family_in(self.server, profile));
        let contended: f64 = r
            .categories
            .iter()
            .filter(|c| matches!(c.key, WaitClass::Lock | WaitClass::Latch | WaitClass::Memory))
            .map(|c| c.share)
            .sum();
        let watch = contended >= CONTENDED_SHARE
            && !self.shared_since_startup(r.scope)
            && r.total_ms.is_some_and(|ms| {
                material(
                    workload.and_then(|w| w.measurement_hours()),
                    self.pressure.and_then(|p| p.uptime_hours),
                    r.scope,
                    contended * ms,
                )
            });
        let status = if watch { TileStatus::Watch } else { TileStatus::Info };
        let mut tile = Tile::new(TileKey::Waits, status, takeaway);
        let since_start = r.scope == WaitScope::SinceStartup;
        tile.detail = if since_start {
            Some(format!("{}.", r.source.trim_end_matches('.')))
        } else {
            lead.detail.clone().or_else(|| Some(category_gist_in(lead.key, profile)))
        };
        let label = if since_start {
            catalog_key!("view.dashboard.waits.metric.since_start")
        } else {
            catalog_key!("view.dashboard.waits.metric.waiting")
        };
        tile.metrics = vec![TileMetric::measured("total", label, r.total_ms, MetricFormat::Duration)];
        tile.items = r
            .categories
            .iter()
            .take(MAX_WAIT_ITEMS)
            .map(|c| {
                let mut item = TileItem::new(ItemKind::Wait, c.key.key(), c.label.clone());
                item.value = Some(format::percent(c.share));
                item.share = Some(c.share);
                item.query_id = c.queries.first().map(|q| q.id.clone());
                item
            })
            .collect();
        tile
    }
}

/// A kind of waiting (`WaitClass`) as a sentence names it after its first word: "Most time goes to disk reads".
pub fn in_sentence(class: WaitClass) -> String {
    match class {
        WaitClass::Rpc => t!("view.dashboard.waits.category.rpc"),
        WaitClass::Storage => t!("view.dashboard.waits.category.storage"),
        WaitClass::Cpu => t!("view.dashboard.waits.category.cpu"),
        WaitClass::Workers => t!("view.dashboard.waits.category.workers"),
        WaitClass::Io => t!("view.dashboard.waits.category.io"),
        WaitClass::Rows => t!("view.dashboard.waits.category.rows"),
        WaitClass::Lock => t!("view.dashboard.waits.category.lock"),
        WaitClass::Latch => t!("view.dashboard.waits.category.latch"),
        WaitClass::Log => t!("view.dashboard.waits.category.log"),
        WaitClass::LogGovernance => t!("view.dashboard.waits.category.log_governance"),
        WaitClass::Network => t!("view.dashboard.waits.category.network"),
        WaitClass::Parallelism => t!("view.dashboard.waits.category.parallelism"),
        WaitClass::Memory => t!("view.dashboard.waits.category.memory"),
        WaitClass::Compilation => t!("view.dashboard.waits.category.compilation"),
        WaitClass::Other => t!("view.dashboard.waits.category.other"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waiting_is_a_real_amount_from_a_minute_a_day_or_a_second_right_now() {
        let of_window = |hours, ms| material(hours, Some(240.0), WaitScope::Window, ms);
        assert!(of_window(Some(48.0), 120_000.0) && !of_window(Some(48.0), 119_999.0));
        assert!(of_window(Some(1.0), 2_500.0) && !of_window(Some(0.9), 1_000_000.0) && !of_window(None, 1_000_000.0));
        assert!(material(None, Some(48.0), WaitScope::SinceStartup, 120_000.0));
        assert!(material(None, None, WaitScope::Sampled, 1_000.0));
        assert!(!material(None, None, WaitScope::Sampled, 999.0));
    }
}

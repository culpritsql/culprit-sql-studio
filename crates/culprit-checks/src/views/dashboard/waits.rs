//! Portable waits dashboard tile.

use culprit_model::{
    Profile, ServerInfo, WaitScope, format, t,
    wait_categories::category_gist_in,
    waits::{WaitClass, WaitsReport},
    workload::RATE_MIN_HOURS,
};

use super::{ItemKindOutput, TileItemOutput, TileKeyOutput, TileMetricOutput, TileOutput, TileStatusOutput, family_in};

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

pub struct WaitsTileInput<'a> {
    pub report: Option<&'a WaitsReport>,
    pub server: &'a ServerInfo,
    pub profile: &'a Profile,
    pub workload_hours: Option<f64>,
    pub uptime_hours: Option<f64>,
    /// True when `WaitScope::SinceStartup` totals aggregate across multiple databases on a shared server.
    pub shared_since_startup: bool,
    /// Present when statement waits are recorded slow-log lock totals rather than a share of elapsed time.
    pub slow_log_lock_takeaway: Option<String>,
}

/// Build the waits tile when wait or activity data is present; returns `None` when the caller should render its
/// engine-specific missing-waits tile.
pub fn waits(input: WaitsTileInput<'_>) -> Option<TileOutput> {
    let report = input.report?;
    if let Some(activity) = report.activity.as_ref() {
        let p = &activity.period;
        let takeaway = activity.categories.first().map_or_else(
            || t!("view.dashboard.waits.activity_none"),
            |c| t!("view.dashboard.waits.activity_share", category = &c.label, share = format::percent(c.share)),
        );
        let mut tile = TileOutput::new(TileKeyOutput::Waits, TileStatusOutput::Info, takeaway);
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
            TileMetricOutput::new(
                "observations",
                &t!("view.dashboard.waits.metric.observations"),
                Some(p.observations),
                format::count(p.observations),
            ),
            TileMetricOutput::new(
                "sample-weight",
                &t!("view.dashboard.waits.metric.sample_weight"),
                Some(p.weighted_observations),
                format::count(p.weighted_observations),
            ),
        ];
        tile.items = activity
            .categories
            .iter()
            .take(6)
            .map(|c| {
                let mut item = TileItemOutput::new(ItemKindOutput::Wait, c.key.key(), c.label.clone());
                item.share = Some(c.share);
                item.value = Some(t!("view.dashboard.waits.of_sample_weight", share = format::percent(c.share)));
                item
            })
            .collect();
        return Some(tile);
    }
    if report.categories.is_empty() {
        return None;
    }
    let r = report;
    let top = &r.categories[0];
    let named = r.categories.iter().find(|c| c.key != WaitClass::Other);
    if r.scope == WaitScope::Statements
        && let Some(takeaway) = input.slow_log_lock_takeaway
    {
        let total_ms = r.total_ms.unwrap_or(0.0);
        let mut tile = TileOutput::new(TileKeyOutput::Waits, TileStatusOutput::Info, takeaway);
        tile.detail = top.detail.clone();
        tile.metrics = vec![TileMetricOutput::new(
            "total",
            &t!("view.dashboard.waits.metric.lock_time"),
            r.total_ms,
            format::duration(total_ms),
        )];
        tile.items = r
            .categories
            .iter()
            .take(6)
            .map(|c| {
                let mut item = TileItemOutput::new(ItemKindOutput::Wait, c.key.key(), c.label.clone());
                item.value = Some(format::duration(c.wait_ms));
                item.query_id = c.queries.first().map(|q| q.id.clone());
                item
            })
            .collect();
        return Some(tile);
    }
    let takeaway = if top.key == WaitClass::Other {
        match named {
            Some(c) => t!(
                "view.dashboard.waits.partly_named",
                category = &c.label,
                share = format::percent(c.share),
                other = format::percent(top.share),
                family = family_in(input.server, input.profile)
            ),
            None => t!("view.dashboard.waits.unnamed", family = family_in(input.server, input.profile)),
        }
    } else {
        match r.categories.get(1).filter(|c| c.share >= 0.05) {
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
    let contended: f64 = r
        .categories
        .iter()
        .filter(|c| matches!(c.key, WaitClass::Lock | WaitClass::Latch | WaitClass::Memory))
        .map(|c| c.share)
        .sum();
    let watch = contended >= 0.25
        && !input.shared_since_startup
        && r.total_ms.is_some_and(|ms| material(input.workload_hours, input.uptime_hours, r.scope, contended * ms));
    let status = if watch { TileStatusOutput::Watch } else { TileStatusOutput::Info };
    let mut tile = TileOutput::new(TileKeyOutput::Waits, status, takeaway);
    let lead = if top.key == WaitClass::Other { named.unwrap_or(top) } else { top };
    let since_start = r.scope == WaitScope::SinceStartup;
    tile.detail = if since_start {
        Some(format!("{}.", r.source.trim_end_matches('.')))
    } else {
        lead.detail.clone().or_else(|| Some(category_gist_in(lead.key, input.profile)))
    };
    let label = if since_start {
        t!("view.dashboard.waits.metric.since_start")
    } else {
        t!("view.dashboard.waits.metric.waiting")
    };
    tile.metrics = vec![TileMetricOutput::new(
        "total",
        &label,
        r.total_ms,
        r.total_ms.map(format::duration).unwrap_or_else(|| t!("view.dashboard.unavailable")),
    )];
    tile.items = r
        .categories
        .iter()
        .take(6)
        .map(|c| {
            let mut item = TileItemOutput::new(ItemKindOutput::Wait, c.key.key(), c.label.clone());
            item.value = Some(format::percent(c.share));
            item.share = Some(c.share);
            item.query_id = c.queries.first().map(|q| q.id.clone());
            item
        })
        .collect();
    Some(tile)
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

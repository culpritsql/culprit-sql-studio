//! Portable database-time dashboard tile.

use culprit_check_kit::statement_handle::{query_handle, query_handle_of};
use culprit_model::{
    catalog_key, format, t,
    workload::{QueryStat, Workload},
};

use super::{
    ItemKindOutput, MetricFormat, PER_DAY_MIN_HOURS, TileItemOutput, TileKeyOutput, TileMetricOutput, TileOutput,
    TileStatusOutput, last, no_workload, span,
};

/// Rate of database time in a recent stretch against the stretch before it.
pub struct Trend {
    pub recent_hours: f64,
    pub baseline_hours: f64,
    pub ratio: f64,
    /// Database time in the recent stretch.
    pub recent_ms: f64,
}

impl Trend {
    /// The recent stretch carries a real amount of work: about a minute of database time a day.
    pub fn material(&self) -> bool {
        self.recent_ms / self.recent_hours * 24.0 >= 60_000.0
    }
}

/// Compare the last day (windows of three days or more) or the last quarter of the timeline with what came before,
/// as database time per hour. Buckets that straddle the cut count in proportion. `None` with too little to compare.
pub fn trend<P, C, V, W, T>(w: &Workload<P, C, V, W, T>) -> Option<Trend> {
    let t = w.timeline.as_ref()?;
    if t.starts.len() < 3 {
        return None;
    }
    let end = format::epoch_seconds(&t.end)?;
    let mut starts: Vec<f64> = t.starts.iter().map(|s| format::epoch_seconds(s)).collect::<Option<_>>()?;
    // The window can begin inside the first bucket; time before it was never counted.
    if let Some(from) = w.window_start.as_deref().and_then(format::epoch_seconds)
        && from > starts[0]
        && from < starts[1]
    {
        starts[0] = from;
    }
    let span_hours = (end - starts[0]) / 3600.0;
    if span_hours < 2.0 {
        return None;
    }
    let mut recent_hours = if span_hours >= 72.0 { 24.0 } else { span_hours / 4.0 };
    let cut = end - recent_hours * 3600.0;
    let mut baseline_hours = span_hours - recent_hours;
    let (mut recent, mut baseline) = (0.0, 0.0);
    for (i, start) in starts.iter().enumerate() {
        let stop = starts.get(i + 1).copied().unwrap_or(end);
        let width = stop - start;
        let time = t.time_ms.get(i).copied().flatten().unwrap_or_default();
        if width <= 0.0 {
            continue;
        }
        let after = ((stop - start.max(cut)).max(0.0) / width).min(1.0);
        // A bucket holding only a lower bound (a running total that fell without a reset) is left out of both sides,
        // time and hours alike: the comparison is of rates over the time that was fully counted.
        if t.is_unknown(i) {
            recent_hours -= width * after / 3600.0;
            baseline_hours -= width * (1.0 - after) / 3600.0;
            continue;
        }
        recent += time * after;
        baseline += time * (1.0 - after);
    }
    if recent_hours <= 0.0 {
        return None;
    }
    // Under a second of database time either side, a ratio is noise.
    if recent + baseline < 1_000.0 || baseline <= 0.0 || baseline_hours <= 0.0 {
        return None;
    }
    Some(Trend {
        recent_hours,
        baseline_hours,
        ratio: (recent / recent_hours) / (baseline / baseline_hours),
        recent_ms: recent,
    })
}

/// The trend's two spans in words that add up to the window.
pub fn trend_spans(t: &Trend) -> (String, String) {
    let (r, b) = (t.recent_hours, t.baseline_hours);
    if r >= 1.5 && b >= 1.5 && r + b < 47.0 {
        let recent = r.round();
        let baseline = ((r + b).round() - recent).max(1.0);
        return (last(recent), span(baseline));
    }
    (last(r), span(b))
}

/// A query that started using another plan inside the window: its share of database time and when.
pub struct PlanChange<'a, P, C, V, W, T> {
    pub query: &'a QueryStat<P, C, V, W, T>,
    pub plan: String,
    pub at: String,
    pub share: f64,
}

/// New plans of queries that matter (2% of database time or more), newest plan per query, biggest share first.
pub fn plan_changes<'a, P: 'a, C: 'a, V: 'a, W: 'a, T: 'a>(
    w: &Workload<P, C, V, W, T>,
    active_app_queries: impl Iterator<Item = &'a QueryStat<P, C, V, W, T>>,
    variant_info: impl Fn(&V) -> (&str, Option<&str>),
) -> Vec<PlanChange<'a, P, C, V, W, T>> {
    let from = w.window_start.as_deref().and_then(format::epoch_seconds);
    let mut out: Vec<PlanChange<'a, P, C, V, W, T>> = active_app_queries
        .filter(|q| q.workload_plans().len() >= 2 && w.statement_share(q) >= 0.02)
        .filter_map(|q| {
            let seen = |p: &V| variant_info(p).1.and_then(format::epoch_seconds);
            let first = q.plans.iter().filter_map(seen).fold(f64::INFINITY, f64::min);
            let newest = q
                .plans
                .iter()
                .filter(|p| seen(p).is_some_and(|t| t > first && from.is_none_or(|f| t >= f)))
                .max_by(|a, b| seen(a).unwrap_or(0.0).total_cmp(&seen(b).unwrap_or(0.0)))?;
            let (id, first_seen) = variant_info(newest);
            Some(PlanChange {
                query: q,
                plan: id.to_string(),
                at: first_seen.unwrap_or_default().to_string(),
                share: w.statement_share(q),
            })
        })
        .collect();
    out.sort_by(|a, b| b.share.total_cmp(&a.share));
    out
}

pub fn db_time<'a, P: 'a, C: 'a, V: 'a, W: 'a, T: 'a>(
    workload: Option<&Workload<P, C, V, W, T>>,
    active_app_queries: impl Iterator<Item = &'a QueryStat<P, C, V, W, T>>,
    variant_info: impl Fn(&V) -> (&str, Option<&str>),
) -> TileOutput {
    let Some(w) = workload else {
        return no_workload(TileKeyOutput::DbTime, t!("view.dashboard.no_workload.db_time"));
    };
    let per_day = w.measurement_hours().is_some_and(|hours| hours >= PER_DAY_MIN_HOURS);
    let window = w.window_phrase();
    let mut metrics = Vec::new();
    if per_day {
        let day = w.per_day(w.total_time_ms).expect("a measured positive window");
        metrics.push(TileMetricOutput::measured(
            "per-day",
            catalog_key!("view.dashboard.db_time.metric.per_day"),
            Some(day),
            MetricFormat::Duration,
        ));
        let runs = w.per_day(w.total_executions).expect("a measured positive window");
        metrics.push(TileMetricOutput::measured(
            "runs-per-day",
            catalog_key!("common.metric.runs_per_day"),
            Some(runs),
            MetricFormat::Count,
        ));
    } else {
        metrics.push(TileMetricOutput::measured(
            "total",
            catalog_key!("view.dashboard.db_time.metric.total"),
            Some(w.total_time_ms),
            MetricFormat::Duration,
        ));
        metrics.push(TileMetricOutput::measured(
            "runs",
            catalog_key!("common.metric.runs"),
            Some(w.total_executions),
            MetricFormat::Count,
        ));
    }
    if let Some(cpu) = w.total_cpu_ms.filter(|_| w.total_time_ms > 0.0) {
        let share = (cpu / w.total_time_ms).min(1.0);
        metrics.push(TileMetricOutput::measured(
            "cpu-share",
            catalog_key!("view.dashboard.db_time.metric.cpu_share"),
            Some(share),
            MetricFormat::Percent,
        ));
    }
    metrics.push(TileMetricOutput::measured(
        "window-hours",
        catalog_key!("view.dashboard.metric.covers"),
        w.measurement_hours(),
        MetricFormat::Hours,
    ));

    let changes = plan_changes(w, active_app_queries, variant_info);
    let total = format::duration(w.total_time_ms);
    let factor = |t: &Trend| t!("common.factor", n = format::digits(format!("{:.1}", t.ratio)));
    let (status, takeaway) = match trend(w) {
        Some(trend) if trend.ratio >= 1.5 && trend.material() => {
            let (recent, baseline) = trend_spans(&trend);
            (
                if trend.ratio >= 3.0 { TileStatusOutput::Bad } else { TileStatusOutput::Watch },
                t!("view.dashboard.db_time.up", factor = factor(&trend), recent = recent, baseline = baseline),
            )
        }
        // Up, but from almost nothing: said as it is, not as steady and not as a warning.
        Some(trend) if trend.ratio >= 1.5 => (
            TileStatusOutput::Info,
            t!(
                "view.dashboard.db_time.up_small",
                factor = factor(&trend),
                recent = trend_spans(&trend).0,
                total = &total,
                window = &window
            ),
        ),
        Some(trend) if trend.ratio <= 1.0 / 1.5 => {
            let (recent, baseline) = trend_spans(&trend);
            (
                TileStatusOutput::Good,
                t!(
                    "view.dashboard.db_time.down",
                    percent = format::percent(1.0 - trend.ratio),
                    recent = recent,
                    baseline = baseline
                ),
            )
        }
        Some(_) if per_day => (
            TileStatusOutput::Good,
            t!(
                "view.dashboard.db_time.steady_per_day",
                per_day = format::duration(w.per_day(w.total_time_ms).expect("a measured positive window"))
            ),
        ),
        Some(_) => (TileStatusOutput::Good, t!("view.dashboard.db_time.steady", total = &total, window = &window)),
        None if per_day => (
            TileStatusOutput::Info,
            t!(
                "view.dashboard.db_time.per_day",
                per_day = format::duration(w.per_day(w.total_time_ms).expect("a measured positive window")),
                window = &window
            ),
        ),
        None => (TileStatusOutput::Info, t!("view.dashboard.db_time.total", total = &total, window = &window)),
    };
    let mut tile = TileOutput::new(TileKeyOutput::DbTime, status, takeaway);
    tile.metrics = metrics;
    tile.detail = match changes.first() {
        Some(c) if changes.len() == 1 => Some(t!(
            "view.dashboard.db_time.plan_change",
            query = query_handle_of(c.query).leading_words(),
            share = format::percent(c.share)
        )),
        Some(c) => Some(t!(
            "view.dashboard.db_time.plan_changes",
            count = changes.len().to_string(),
            query = query_handle(c.query),
            share = format::percent(c.share)
        )),
        None if !w.is_windowed() && w.timeline.as_ref().is_none_or(|t| t.starts.len() < 2) => {
            Some(t!("view.dashboard.db_time.running_totals", source = w.source_name()))
        }
        None => None,
    };
    tile.items = changes
        .iter()
        .take(5)
        .map(|c| {
            let mut item = TileItemOutput::new(ItemKindOutput::PlanChange, c.plan.clone(), query_handle(c.query));
            item.value = Some(format::percent(c.share));
            item.share = Some(c.share);
            item.query_id = Some(c.query.id.clone());
            item.at = Some(c.at.clone());
            item
        })
        .collect();
    tile
}

//! Portable database-time dashboard tile.

use crate::views::database_time::DatabaseTime;
use culprit_check_kit::settings::counter_rate_per_day;
use culprit_check_kit::statement_handle::{query_handle, query_handle_of};
use culprit_model::{
    catalog_key,
    finding::NewPlan,
    format, t,
    workload::{PlanVariant, QueryStat, Workload},
};

use super::{evidence::DashboardQueries, no_workload};
use culprit_model::reports::dashboard::{
    ItemKind, MetricFormat, Tile, TileItem, TileKey, TileMetric, TileStatus, last, span,
};

/// Rate of database time in a recent stretch against the stretch before it.
pub struct Trend {
    /// Hours observed on each side. Missing buckets never dilute either rate.
    pub recent_hours: f64,
    pub baseline_hours: f64,
    pub ratio: f64,
    /// Database time in the recent stretch.
    pub recent_ms: f64,
    /// When measurements have gaps, labels still refer to the full elapsed periods.
    partial_window: Option<ComparisonWindow>,
}

struct ComparisonWindow {
    recent_hours: f64,
    baseline_hours: f64,
}

impl Trend {
    /// The recent stretch carries a real amount of work: about a minute of database time a day.
    pub fn material(&self) -> bool {
        const MATERIAL_MS_PER_DAY: f64 = 60_000.0;
        counter_rate_per_day(Some(self.recent_hours), self.recent_ms).is_some_and(|rate| rate >= MATERIAL_MS_PER_DAY)
    }
}

/// Compare the last day (windows of three days or more) or the last quarter of the timeline with what came before,
/// as database time per hour. Buckets that straddle the cut count in proportion. `None` with too little to compare.
pub fn trend<P, C, V, W>(w: &Workload<P, C, V, W>) -> Option<Trend> {
    const SECONDS_PER_HOUR: f64 = 3600.0;
    const DAY: f64 = 24.0 * SECONDS_PER_HOUR;
    const MIN_COMBINED_MS: f64 = 1_000.0;

    let series = DatabaseTime::from_workload(w)?;
    if series.bucket_count() < 3 {
        return None;
    }
    let span = series.end() - series.start();
    let cut = series.end() - if span >= 3.0 * DAY { DAY } else { span / 4.0 };
    let baseline = series.within(series.start(), cut)?;
    let recent = series.within(cut, series.end())?;
    if recent.milliseconds + baseline.milliseconds < MIN_COMBINED_MS || baseline.milliseconds <= 0.0 {
        return None;
    }
    let recent_hours = recent.seconds / SECONDS_PER_HOUR;
    let baseline_hours = baseline.seconds / SECONDS_PER_HOUR;
    let recent_rate = counter_rate_per_day(Some(recent_hours), recent.milliseconds)?;
    let baseline_rate = counter_rate_per_day(Some(baseline_hours), baseline.milliseconds)?;
    let ratio = recent_rate / baseline_rate;
    let partial_window = (recent.missing || baseline.missing).then_some(ComparisonWindow {
        recent_hours: (series.end() - cut) / SECONDS_PER_HOUR,
        baseline_hours: (cut - series.start()) / SECONDS_PER_HOUR,
    });
    ratio.is_finite().then_some(Trend {
        recent_hours,
        baseline_hours,
        ratio,
        recent_ms: recent.milliseconds,
        partial_window,
    })
}

/// The trend's two spans in words that add up to the window.
pub fn trend_spans(t: &Trend) -> (String, String) {
    let (r, b) = match &t.partial_window {
        Some(period) => (period.recent_hours, period.baseline_hours),
        None => (t.recent_hours, t.baseline_hours),
    };
    if r >= 1.5 && b >= 1.5 && r + b < 47.0 {
        let recent = r.round();
        let baseline = ((r + b).round() - recent).max(1.0);
        return (last(recent), span(baseline));
    }
    (last(r), span(b))
}

/// A query that started using another plan inside the window: its share of database time and when.
struct PlanChange<'a, P, C, R, W> {
    query: &'a QueryStat<P, C, PlanVariant<R>, W>,
    plan: &'a str,
    at: &'a str,
    share: f64,
}

/// New plans of queries that matter (2% of database time or more), newest plan per query, biggest share first.
fn plan_changes<'a, P, C, R, W>(
    workload: &Workload<P, C, PlanVariant<R>, W>,
    queries: &DashboardQueries<'a, P, C, PlanVariant<R>, W>,
) -> Vec<PlanChange<'a, P, C, R, W>> {
    const MIN_SHARE: f64 = 0.02;
    let from = workload.window_start.as_deref().and_then(format::epoch_seconds);
    let mut changes: Vec<_> = queries
        .rows
        .iter()
        .filter(|row| !row.is_history && row.share >= MIN_SHARE)
        .filter_map(|row| {
            let plans = row.query.workload_plans();
            if plans.len() < 2 {
                return None;
            }
            let mut first = f64::INFINITY;
            let (latest, newest, at) = plans
                .iter()
                .filter_map(|plan| {
                    let at = plan.first_seen.as_deref()?;
                    let seen = format::epoch_seconds(at)?;
                    first = first.min(seen);
                    Some((seen, plan, at))
                })
                .max_by(|a, b| a.0.total_cmp(&b.0))?;
            (latest > first && from.is_none_or(|start| latest >= start)).then_some(PlanChange {
                query: row.query,
                plan: &newest.id,
                at,
                share: row.share,
            })
        })
        .collect();
    changes.sort_by(|a, b| b.share.total_cmp(&a.share));
    changes
}

/// How many plan changes the tile lists and the workload chart flags.
const SHOWN_CHANGES: usize = 5;

/// The plan changes the tile lists, for the report's summary.
pub fn new_plans<P, C, R, W>(queries: &DashboardQueries<'_, P, C, PlanVariant<R>, W>) -> Vec<NewPlan> {
    let Some(workload) = queries.workload else { return Vec::new() };
    let changes = plan_changes(workload, queries).into_iter().take(SHOWN_CHANGES);
    changes
        .map(|change| NewPlan {
            query: change.query.id.clone(),
            plan: change.plan.to_owned(),
            at: change.at.to_owned(),
            share: change.share,
        })
        .collect()
}

pub fn db_time<P, C, R, W>(queries: &DashboardQueries<'_, P, C, PlanVariant<R>, W>) -> Tile {
    let Some(w) = queries.workload else {
        return no_workload(TileKey::DbTime, t!("view.dashboard.no_workload.db_time"));
    };
    let daily = culprit_model::workload::assessment::DailyWorkload::measured(w);
    let window = w.window_phrase();
    let mut metrics = Vec::new();
    if let Some(day) = &daily {
        metrics.push(TileMetric::measured(
            "per-day",
            catalog_key!("view.dashboard.db_time.metric.per_day"),
            Some(day.time_ms),
            MetricFormat::Duration,
        ));
        metrics.push(TileMetric::measured(
            "runs-per-day",
            catalog_key!("common.metric.runs_per_day"),
            Some(day.runs),
            MetricFormat::Count,
        ));
    } else {
        metrics.push(TileMetric::measured(
            "total",
            catalog_key!("view.dashboard.db_time.metric.total"),
            Some(w.total_time_ms),
            MetricFormat::Duration,
        ));
        metrics.push(TileMetric::measured(
            "runs",
            catalog_key!("common.metric.runs"),
            Some(w.total_executions),
            MetricFormat::Count,
        ));
    }
    if let Some(cpu) = w.total_cpu_ms.filter(|_| w.total_time_ms > 0.0) {
        let share = (cpu / w.total_time_ms).min(1.0);
        metrics.push(TileMetric::measured(
            "cpu-share",
            catalog_key!("view.dashboard.db_time.metric.cpu_share"),
            Some(share),
            MetricFormat::Percent,
        ));
    }
    metrics.push(TileMetric::measured(
        "window-hours",
        catalog_key!("view.dashboard.metric.covers"),
        w.measurement_hours(),
        MetricFormat::Hours,
    ));

    let changes = plan_changes(w, queries);
    let total = format::duration(w.total_time_ms);
    let factor = |t: &Trend| t!("common.factor", n = format::digits(format!("{:.1}", t.ratio)));
    let comparison = trend(w);
    let (status, takeaway) = match (comparison.as_ref(), daily) {
        (Some(trend), _) if trend.ratio >= 1.5 && trend.material() => {
            let (recent, baseline) = trend_spans(trend);
            (
                if trend.ratio >= 3.0 { TileStatus::Bad } else { TileStatus::Watch },
                t!("view.dashboard.db_time.up", factor = factor(trend), recent = recent, baseline = baseline),
            )
        }
        // Up, but from almost nothing: said as it is, not as steady and not as a warning.
        (Some(trend), _) if trend.ratio >= 1.5 => (
            TileStatus::Info,
            t!(
                "view.dashboard.db_time.up_small",
                factor = factor(trend),
                recent = trend_spans(trend).0,
                total = &total,
                window = &window
            ),
        ),
        (Some(trend), _) if trend.ratio <= 1.0 / 1.5 => {
            let (recent, baseline) = trend_spans(trend);
            (
                TileStatus::Good,
                t!(
                    "view.dashboard.db_time.down",
                    percent = format::percent(1.0 - trend.ratio),
                    recent = recent,
                    baseline = baseline
                ),
            )
        }
        (Some(_), Some(day)) => {
            (TileStatus::Good, t!("view.dashboard.db_time.steady_per_day", per_day = format::duration(day.time_ms)))
        }
        (Some(_), None) => (TileStatus::Good, t!("view.dashboard.db_time.steady", total = &total, window = &window)),
        (None, Some(day)) => (
            TileStatus::Info,
            t!("view.dashboard.db_time.per_day", per_day = format::duration(day.time_ms), window = &window),
        ),
        (None, None) => (TileStatus::Info, t!("view.dashboard.db_time.total", total = &total, window = &window)),
    };
    let takeaway = if comparison.is_some_and(|t| t.partial_window.is_some()) {
        t!("view.dashboard.db_time.partial", comparison = takeaway)
    } else {
        takeaway
    };
    let mut tile = Tile::new(TileKey::DbTime, status, takeaway);
    tile.metrics = metrics;
    tile.detail = match changes.first() {
        Some(c) if changes.len() == 1 => Some(t!(
            "view.dashboard.db_time.plan_change",
            query = query_handle_of(c.query, queries.grammar).leading_words(),
            share = format::percent(c.share)
        )),
        Some(c) => Some(t!(
            "view.dashboard.db_time.plan_changes",
            count = format::digits(changes.len().to_string()),
            query = query_handle(c.query, queries.grammar),
            share = format::percent(c.share)
        )),
        None if !w.is_windowed() && w.timeline.as_ref().is_none_or(|t| t.starts.len() < 2) => {
            Some(t!("view.dashboard.db_time.running_totals", source = w.source_name()))
        }
        None => None,
    };
    tile.items = changes
        .iter()
        .take(SHOWN_CHANGES)
        .map(|c| {
            let mut item =
                TileItem::new(ItemKind::PlanChange, c.plan, query_handle(c.query, queries.grammar)).named("query");
            item.value = Some(format::percent(c.share));
            item.share = Some(c.share);
            item.query_id = Some(c.query.id.clone());
            item.at = Some(c.at.to_owned());
            item
        })
        .collect();
    tile
}

#[cfg(test)]
mod tests {
    use super::{super::evidence::Statement, *};
    use crate::{test_grammar::DOUBLE_GRAMMAR, tests::queries::plan, views::database_time::tests::workload};
    use culprit_check_kit::test_support::ScanFixture;

    #[test]
    fn trend_spans_add_up_to_the_window() {
        let t = Trend {
            recent_hours: 10.25 / 4.0,
            baseline_hours: 10.25 * 3.0 / 4.0,
            ratio: 2.0,
            recent_ms: 0.0,
            partial_window: None,
        };
        assert_eq!(trend_spans(&t), ("the last 3 hours".to_string(), "7 hours".to_string()));
        let day = Trend { recent_hours: 24.0, baseline_hours: 48.0, ratio: 2.0, recent_ms: 0.0, partial_window: None };
        assert_eq!(trend_spans(&day), ("the last day".to_string(), "2 days".to_string()));
    }

    #[test]
    fn a_gap_at_the_end_does_not_move_the_observed_increase_into_the_missing_hour() {
        let mut times = [Some(60_000.0); 8];
        times[6] = Some(180_000.0);
        times[7] = None;
        let w = workload(60, &times);
        let comparison = trend(&w).unwrap();
        assert_eq!(comparison.ratio, 3.0);
        assert_eq!(comparison.recent_hours, 1.0);
        let tile = db_time(&DashboardQueries { workload: Some(&w), rows: Vec::new(), grammar: &DOUBLE_GRAMMAR });
        assert_eq!(tile.status, TileStatus::Bad);
        assert!(tile.takeaway.contains("the last 2 hours"), "{}", tile.takeaway);
        assert!(tile.takeaway.contains("only the measured intervals"), "{}", tile.takeaway);
    }
    #[test]
    fn a_new_plan_is_named_from_two_percent_of_the_database_time() {
        let fixture = ScanFixture::healthy()
            .query("orders", "SELECT total FROM app.orders WHERE id = 7", |query| {
                query.plans = [("old", "2026-10-02T00:00:00Z"), ("new", "2026-10-10T00:00:00Z")]
                    .map(|(id, seen)| PlanVariant { first_seen: Some(seen.into()), ..plan(id, 10.0, 1.0) })
                    .to_vec();
            })
            .admit();
        let workload = fixture.base().fields().workload.as_ref().unwrap();
        let named = |share: f64| {
            let rows = vec![Statement { query: &workload.queries[0], is_history: false, share }];
            let queries = DashboardQueries { workload: Some(workload), rows, grammar: &DOUBLE_GRAMMAR };
            let listed =
                |tile: Tile| tile.items.into_iter().map(|item| (item.id, item.at.unwrap())).collect::<Vec<_>>();
            let flagged: Vec<_> = new_plans(&queries).into_iter().map(|new| (new.plan, new.at)).collect();
            assert_eq!(flagged, listed(db_time(&queries)), "the chart flags what the tile lists");
            flagged.first().map(|(plan, _)| plan.clone())
        };
        assert_eq!(named(0.02).as_deref(), Some("new"));
        assert_eq!(named(0.0199), None);
    }

    /// Six hours at a steady rate, then two hours at `recent` milliseconds each.
    fn after(steady: f64, recent: f64) -> Workload {
        let mut times = [Some(steady); 8];
        (times[6], times[7]) = (Some(recent), Some(recent));
        workload(60, &times)
    }

    fn tile(w: &Workload) -> Tile {
        db_time(&DashboardQueries { workload: Some(w), rows: Vec::new(), grammar: &DOUBLE_GRAMMAR })
    }

    /// Half as much again is a rise, three times as much a steep one, and a third less a fall.
    #[test]
    fn a_change_of_half_is_said_and_a_threefold_one_is_bad() {
        let status = |recent| tile(&after(60_000.0, recent)).status;
        use TileStatus::{Bad, Good, Watch};
        assert_eq!([status(89_999.0), status(90_000.0)], [Good, Watch]);
        assert_eq!([status(179_999.0), status(180_000.0)], [Watch, Bad]);
        let falls =
            |recent: f64| tile(&after(60_000.0, recent)).takeaway.contains(&format::percent(1.0 - recent / 60_000.0));
        assert_eq!([falls(40_000.0), falls(41_000.0)], [true, false]);
    }

    /// A minute of work a day is a real amount. Less of it can grow without needing a look.
    #[test]
    fn a_rise_from_almost_nothing_is_no_warning() {
        let shown = |recent: f64| {
            let tile = tile(&after(500.0, recent));
            (tile.status, tile.takeaway.contains(&format::duration(3_000.0 + 2.0 * recent)))
        };
        assert_eq!(shown(2_499.0), (TileStatus::Info, true));
        assert_eq!(shown(2_500.0).0, TileStatus::Bad);
    }

    /// Under a second in all, or nothing before, there is nothing to compare.
    #[test]
    fn a_trend_needs_a_second_of_work_and_something_before() {
        assert!(trend(&after(125.0, 125.0)).is_some());
        assert!(trend(&after(124.0, 125.0)).is_none());
        assert!(trend(&after(0.0, 60_000.0)).is_none());
        assert!(trend(&workload(120, &[Some(60_000.0); 3])).is_some());
        assert!(trend(&workload(120, &[Some(60_000.0); 2])).is_none());
    }

    #[test]
    fn spans_are_rounded_together_under_two_days() {
        let spans = |recent_hours, baseline_hours| {
            trend_spans(&Trend { recent_hours, baseline_hours, ratio: 2.0, recent_ms: 0.0, partial_window: None })
        };
        // Alone, the first would say 2 days and the second 1 hour.
        assert_eq!(spans(1.6, 4.9), (last(2.0), span(5.0)));
        assert_eq!(spans(1.4, 4.6), (last(1.4), span(4.6)));
        assert_eq!(spans(4.6, 1.4), (last(4.6), span(1.4)));
        assert_eq!(spans(23.5, 23.5), (last(23.5), span(23.5)));
        assert_eq!(spans(23.5, 23.4), (last(24.0), span(23.0)));
    }

    /// The latest plan has to be new in this window and have one before it.
    #[test]
    fn a_plan_is_new_when_it_came_after_another_inside_the_window() {
        let flagged = |first: &str, second: &str| {
            let fixture = ScanFixture::healthy()
                .query("orders", "SELECT total FROM app.orders WHERE id = 7", |query| {
                    query.plans = [("one", first), ("two", second)]
                        .map(|(id, seen)| PlanVariant { first_seen: Some(seen.into()), ..plan(id, 10.0, 1.0) })
                        .to_vec();
                })
                .admit();
            let workload = fixture.base().fields().workload.as_ref().unwrap();
            let row = |is_history| vec![Statement { query: &workload.queries[0], is_history, share: 0.5 }];
            [false, true].map(|history| {
                db_time(&DashboardQueries { workload: Some(workload), rows: row(history), grammar: &DOUBLE_GRAMMAR })
                    .items
                    .len()
            })
        };
        const BEFORE: &str = "2026-09-20T00:00:00Z";
        assert_eq!(flagged(BEFORE, ScanFixture::WINDOW_START), [1, 0]);
        assert_eq!(flagged(BEFORE, "2026-09-30T00:00:00Z"), [0, 0], "older than the window");
        assert_eq!(flagged("2026-10-05T00:00:00Z", "2026-10-05T00:00:00Z"), [0, 0], "both came at once");
    }

    /// One changed statement is named by its first words, two are counted.
    #[test]
    fn running_totals_and_plan_changes_are_explained() {
        let mut w = after(60_000.0, 60_000.0);
        assert_eq!(tile(&w).detail, None);
        w.windowed = false;
        assert_eq!(tile(&w).detail, None, "two scans were compared");
        w.timeline = None;
        let totals = t!("view.dashboard.db_time.running_totals", source = w.source_name());
        assert_eq!(tile(&w).detail, Some(totals));
        w.windowed = true;
        assert_eq!(tile(&w).detail, None);
    }

    #[test]
    fn processor_time_is_a_share_of_measured_time() {
        let shares = |total: f64| {
            let mut w = after(60_000.0, 60_000.0);
            (w.total_time_ms, w.total_cpu_ms) = (total, Some(300.0));
            tile(&w).metrics.iter().find(|metric| metric.key == "cpu-share").and_then(|metric| metric.value)
        };
        assert_eq!([shares(1_000.0), shares(200.0), shares(0.0)], [Some(0.3), Some(1.0), None]);
    }
}

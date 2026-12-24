//! Compare periods using admitted scan counters. Native plan lookups remain with the reader.
use std::collections::{BTreeMap, BTreeSet};

use super::trends::{self, Counters, QueryMeta, StepKind};
use culprit_model::changes::{
    ChangeRequest, CompareOptions, Period, PeriodData, PeriodStats, PlanPeriods, QueryPeriods, epoch, resolve,
};
use culprit_model::{
    Result,
    format::{self, iso_from_epoch as iso},
    i18n::ReportText,
    message, t,
    workload::TimelineSource,
};

/// The plan identity of a scan comparison is local to this query and pair of periods.
/// No shape, identifier or unkeyed hash of the shape crosses the comparison boundary.
const FIRST_PLAN: &str = "1";
const SECOND_PLAN: &str = "2";

/// Restrict period selection to the current series, or to the requested population without a current scan.
pub fn compare_scans(
    mut history: Vec<Counters>,
    latest: Option<&Counters>,
    request: &ChangeRequest,
    now: f64,
) -> Result<PeriodData> {
    history.retain(|c| match latest {
        Some(latest) => latest.same_series(c),
        None => c.measurement.as_ref().is_some_and(|measurement| measurement.population == request.workload_population),
    });
    let (baseline, recent) = match request.is_default().then(|| default_scan_periods(&history)).flatten() {
        Some(periods) => periods,
        None => resolve(request, scan_bounds(&history, now))?,
    };
    Ok(from_scans(&history, &baseline, &recent))
}

fn scan_bounds(history: &[Counters], now: f64) -> (f64, f64) {
    let (first, last) = history
        .iter()
        .filter_map(|c| epoch(&c.taken_at))
        .fold((f64::INFINITY, f64::NEG_INFINITY), |(first, last), at| (first.min(at), last.max(at)));
    if first.is_finite() && last > first { (first, last) } else { (now - 86_400.0, now) }
}

/// For sources compared through scans, the natural default: since the previous scan, against the gap before it.
pub fn default_scan_periods(history: &[Counters]) -> Option<(Period, Period)> {
    let anchor = history.iter().filter_map(|c| Some((epoch(&c.taken_at)?, c))).max_by(|a, b| a.0.total_cmp(&b.0))?.1;
    let mut times: Vec<f64> =
        history.iter().filter(|c| c.same_series(anchor)).filter_map(|c| epoch(&c.taken_at)).collect();
    times.sort_by(f64::total_cmp);
    let n = times.len();
    (n >= 3).then(|| {
        (
            Period { start: iso(times[n - 3]), end: iso(times[n - 2]) },
            Period { start: iso(times[n - 2]), end: iso(times[n - 1]) },
        )
    })
}

pub fn options(request: &ChangeRequest) -> CompareOptions {
    let mut options = CompareOptions::default();
    if let Some(min) = request.min_executions.filter(|m| *m >= 1.0) {
        options.min_executions = min;
    }
    if let Some(threshold) = request.threshold.filter(|t| *t > 1.0) {
        options.threshold = threshold;
    }
    options
}

/// The scan nearest to `t`.
fn nearest(points: &[(f64, &Counters)], t: f64) -> usize {
    points
        .iter()
        .enumerate()
        .min_by(|a, b| (a.1.0 - t).abs().total_cmp(&(b.1.0 - t).abs()))
        .map(|(i, _)| i)
        .unwrap_or(0)
}

/// What ran between scans `from` and `to` (indexes into `points`): totals, and each query's `[time, runs]` when every
/// step in between could account for it.
struct Span {
    time_ms: f64,
    executions: f64,
    /// Steps whose totals shrank without the source resetting (entries evicted): the totals hold only what the
    /// statements still there grew by.
    unknown_steps: usize,
    queries: BTreeMap<String, Option<[f64; 2]>>,
}

fn span(points: &[(f64, &Counters)], from: usize, to: usize) -> Span {
    let mut out = Span { time_ms: 0.0, executions: 0.0, unknown_steps: 0, queries: BTreeMap::new() };
    for (_, c) in &points[from..=to] {
        for id in c.queries.keys() {
            out.queries.entry(id.clone()).or_insert(Some([0.0, 0.0]));
        }
    }
    for pair in points[from..=to].windows(2) {
        let ((ta, a), (_, b)) = (pair[0], pair[1]);
        // A reset only when the source says so: totals also shrink when entries are evicted, and then the later totals
        // are not "everything since", only what the entries still there grew by.
        let kind = trends::step_kind(a, b);
        match kind {
            StepKind::Reset => {
                out.time_ms += b.total_time_ms;
                out.executions += b.total_executions;
            }
            StepKind::Growth => {
                out.time_ms += b.total_time_ms - a.total_time_ms;
                out.executions += b.total_executions - a.total_executions;
            }
            StepKind::Unknown => {
                out.unknown_steps += 1;
                for id in b.queries.keys() {
                    if let Some(v) = trends::query_step(kind, ta, a, b, id, None) {
                        out.time_ms += v[0];
                        out.executions += v[1];
                    }
                }
            }
        }
        for (id, value) in out.queries.iter_mut() {
            let first = b.meta.get(id).and_then(|m| m.first_seen.as_deref()).and_then(epoch);
            let step = match (a.queries.get(id), b.queries.get(id)) {
                (_, Some(_)) => trends::query_step(kind, ta, a, b, id, first),
                // Gone from the later scan: either it stopped or it fell out of the heaviest queries; unknown.
                (Some(_), None) => None,
                (None, None) => Some([0.0, 0.0]),
            };
            *value = match (*value, step) {
                (Some(v), Some(s)) => Some([v[0] + s[0], v[1] + s[1]]),
                _ => None,
            };
        }
    }
    out
}

/// Period data from Culprit's own scans of a source that keeps only running totals.
pub fn from_scans(history: &[Counters], baseline: &Period, recent: &Period) -> PeriodData {
    let mut data = PeriodData {
        source: TimelineSource::Scans,
        baseline: baseline.clone(),
        recent: recent.clone(),
        ..Default::default()
    };
    let cutoff = epoch(&recent.end).unwrap_or(f64::NEG_INFINITY);
    let anchor = history
        .iter()
        .filter_map(|c| Some((epoch(&c.taken_at)?, c)))
        .filter(|(at, _)| *at <= cutoff)
        .max_by(|a, b| a.0.total_cmp(&b.0))
        .map(|(_, c)| c);
    data.population = anchor.and_then(|c| c.measurement.as_ref()).and_then(|m| m.population.clone());
    let mut points: Vec<(f64, &Counters)> = history
        .iter()
        .filter(|c| anchor.is_some_and(|a| c.same_series(a)))
        .filter_map(|c| Some((epoch(&c.taken_at)?, c)))
        .collect();
    points.sort_by(|a, b| a.0.total_cmp(&b.0));
    let at = |p: &Period| (epoch(&p.start).unwrap_or(0.0), epoch(&p.end).unwrap_or(0.0));
    let ((b0, _), (r0, r1)) = (at(baseline), at(recent));
    if points.len() < 3 {
        let why = ReportText::worded(|| {
            let few = t!("engine.changes.too_few_scans", count = format::digits(points.len().to_string()));
            [few, t!("engine.changes.scan_again")].join(" ")
        });
        data.notes.push(why.clone());
        data.unavailable = Some(why);
        return data;
    }
    let end = nearest(&points, r1);
    let mut mid = nearest(&points, r0).min(end.saturating_sub(1));
    let mut start = nearest(&points, b0).min(mid.saturating_sub(1));
    if start == mid {
        mid = (start + 1).min(end.saturating_sub(1));
        if mid == start {
            start = mid.saturating_sub(1);
        }
    }
    if !(start < mid && mid < end) {
        let why = ReportText::from(message!("engine.changes.outside_periods"));
        data.notes.push(why.clone());
        data.unavailable = Some(why);
        return data;
    }
    data.baseline = Period { start: iso(points[start].0), end: iso(points[mid].0) };
    data.recent = Period { start: iso(points[mid].0), end: iso(points[end].0) };
    let wanted = (r0 - b0).max(1.0);
    data.baseline_coverage = ((points[mid].0 - points[start].0) / wanted).clamp(0.0, 1.0);
    // What the scans say about a later or earlier stretch says nothing about the one that was asked for.
    let observed = points[end].0.min(r1) - points[mid].0.max(r0);
    data.recent_coverage = Some((observed / (r1 - r0).max(1.0)).clamp(0.0, 1.0));
    // A later scan holds what ran after this one, even when the period ends nearer to this one.
    let last = end + 1 == points.len();
    data.recorded_until = (last && points[end].0 < r1).then(|| iso(points[end].0));
    let scans = end - start + 1;
    data.periods_from_scans = Some(ReportText::worded(|| {
        t!(
            "engine.changes.periods_follow_scans",
            n = scans,
            count = format::digits(scans.to_string()),
            from = culprit_model::changes::short_time(&iso(points[start].0)),
            to = culprit_model::changes::short_time(&iso(points[end].0))
        )
    }));

    let before = span(&points, start, mid);
    let after = span(&points, mid, end);
    if before.unknown_steps + after.unknown_steps > 0 {
        data.notes.push(message!("engine.changes.lower_bound").into());
    }
    data.baseline_total = PeriodStats::measured(before.executions, before.time_ms);
    data.recent_total = PeriodStats::measured(after.executions, after.time_ms);

    let meta_at = |i: usize, id: &str| -> Option<&QueryMeta> { points[i].1.meta.get(id) };
    // Scans that recorded no queries at all (statistics just reset, or nothing ran): a new query isn't "untracked", there
    // was simply nothing to compare it with.
    let baseline_empty = points[start..=mid].iter().all(|(_, c)| c.queries.is_empty());
    let latest_meta = |id: &str, from: usize, to: usize| (from..=to).rev().find_map(|i| meta_at(i, id));
    let ids: BTreeSet<String> = before.queries.keys().chain(after.queries.keys()).cloned().collect();
    for id in ids {
        let known = |s: &Span| s.queries.get(&id).copied().flatten();
        let b = known(&before).filter(|v| v[1] > 0.0).map(|v| PeriodStats::measured(v[1], v[0]));
        let r = known(&after).filter(|v| v[1] > 0.0).map(|v| PeriodStats::measured(v[1], v[0]));
        let unknown_before = before.queries.get(&id).is_none_or(Option::is_none);
        let unknown_after = after.queries.get(&id).is_none_or(Option::is_none);
        let meta = latest_meta(&id, start, end);
        let untracked = match (&b, &r) {
            (None, Some(_)) if unknown_before && baseline_empty => {
                Some(message!("engine.changes.untracked.empty_before"))
            }
            (None, Some(_)) if unknown_before => Some(message!("engine.changes.untracked.not_tracked")),
            (Some(_), None) if unknown_after => Some(message!("engine.changes.untracked.dropped_out")),
            _ => None,
        };
        // A query the source says last ran before the recent period really stopped; one it says first ran after the
        // baseline really is new (pg_stat_statements' stats_since, Query Store's first execution).
        let stopped = meta.and_then(|m| m.last_seen.as_deref()).and_then(epoch).is_some_and(|t| t < points[mid].0);
        let started = meta
            .and_then(|m| m.first_seen.as_deref())
            .and_then(epoch)
            .is_some_and(|first| trends::first_ran_after(first, points[mid].0));
        let untracked = if stopped || (started && b.is_none()) { None } else { untracked };

        let shape_before =
            latest_meta(&id, start, mid).and_then(|m| Some((m.shape.clone()?, m.hot.as_ref().map(|hot| hot.label()))));
        let shape_after =
            latest_meta(&id, mid, end).and_then(|m| Some((m.shape.clone()?, m.hot.as_ref().map(|hot| hot.label()))));
        let first_after = shape_after.as_ref().and_then(|(shape, _)| {
            (mid..=end)
                .find(|&i| meta_at(i, &id).and_then(|m| m.shape.as_ref()) == Some(shape))
                .map(|i| iso(points[i].0))
        });
        let plans = match (shape_before, shape_after) {
            (Some((a, hot_a)), Some((later, hot_b))) if a == later => vec![PlanPeriods {
                id: FIRST_PLAN.into(),
                label: hot_a.or(hot_b),
                baseline: b.clone(),
                recent: r.clone(),
                first_recent: None,
            }],
            (Some((_, hot_a)), Some((_, hot_b))) => vec![
                PlanPeriods {
                    id: FIRST_PLAN.into(),
                    label: hot_a,
                    baseline: b.clone(),
                    recent: None,
                    first_recent: None,
                },
                PlanPeriods {
                    id: SECOND_PLAN.into(),
                    label: hot_b,
                    baseline: None,
                    recent: r.clone(),
                    first_recent: first_after,
                },
            ],
            _ => Vec::new(),
        };
        data.queries.push(QueryPeriods {
            query_id: id.clone(),
            text: meta.map(|m| m.text.clone()).unwrap_or_default(),
            object_name: None,
            baseline: b,
            recent: r,
            plans,
            untracked: untracked.map(ReportText::from),
        });
    }
    data
}

#[cfg(test)]
mod tests;

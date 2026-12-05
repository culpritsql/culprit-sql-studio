//! Measured statement impact and wording shared by workload diagnoses.

use crate::{Evidence, ImpactEvidence, ScoreBasis};
use culprit_model::finding::QueryRef;
use culprit_model::span::{SpanLength, last_span, span_length};
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{Profile, format, t};

fn workload_window_phrase<P, C, V, W, T>(
    workload: Option<&culprit_model::workload::Workload<P, C, V, W, T>>,
) -> String {
    if let Some(workload) = workload {
        if workload.log.is_some() {
            return t!("common.signals.window.over", window = workload.window_phrase());
        }
        if let Some(hours) = workload.measurement_hours() {
            if workload.is_windowed() {
                return t!("common.signals.window.in", window = last_span(hours));
            }
            if hours > 0.0 {
                return began_ago(hours);
            }
        }
    }
    t!("common.signals.window.began")
}

/// "since its statistics began 1277 days ago", worded whole per unit.
fn began_ago(hours: f64) -> String {
    let count = |n: f64| format::digits(format!("{n}"));
    match span_length(hours) {
        SpanLength::Days(n) => t!("common.signals.window.began_days_ago", n = n, count = count(n)),
        SpanLength::Hours(n) => t!("common.signals.window.began_hours_ago", n = n, count = count(n)),
        SpanLength::Minutes(n) => {
            t!("common.signals.window.began_minutes_ago", n = n, count = count(n))
        }
    }
}

pub fn workload_ran_phrase<P, C, V, W, T>(
    workload: Option<&culprit_model::workload::Workload<P, C, V, W, T>>,
    q: &culprit_model::workload::QueryStat<P, C, V, W, T>,
) -> String {
    workload
        .map(|w| w.cadence(q))
        .filter(|c| c.is_burst())
        .and_then(|c| c.when())
        .unwrap_or_else(|| workload_window_phrase(workload))
}

/// "40%", or "almost all" when rounding would claim 100%.
pub fn share_words(share: f64) -> String {
    if share >= 0.97 { t!("common.signals.almost_all") } else { format::percent(share) }
}

pub fn workload_at_least<P, C, V, W, T>(
    workload: &culprit_model::workload::Workload<P, C, V, W, T>,
    server: &culprit_model::ServerInfo,
    profile: &Profile,
    q: &culprit_model::workload::QueryStat<P, C, V, W, T>,
    total: f64,
    per_day: f64,
) -> bool {
    if profile.workload_window_start_is_exact_reset()
        && !culprit_model::version_at_least(&server.version, [14, 0, 0])
        && !workload.is_windowed()
    {
        return false;
    }
    let Some(hours) = workload.measurement_hours() else { return false };
    workload.rate_per_day_of(q, total).is_some_and(|rate| rate >= per_day)
        || (hours > 0.0 && hours <= 24.0 && total >= per_day)
}

pub fn statement_evidence<P, C, V, W, T>(
    workload: &Workload<P, C, V, W, T>,
    query: &QueryStat<P, C, V, W, T>,
    severity: culprit_model::Severity,
) -> Evidence {
    let impact = query_impact(workload, &[query]).expect("one statement has an impact");
    let share = impact.share;
    Evidence {
        impact: ImpactEvidence {
            score: ScoreBasis::Explicit(crate::share_score(share).max(crate::severity_score(severity))),
            db_time_share: Some(share),
            time_ms_per_day: impact.per_day_ms,
        },
        queries: vec![QueryRef { id: query.id.clone(), plan_node: None, note: None }],
        last_seen: query.last_seen.as_deref().and_then(|at| culprit_model::UtcInstant::parse(at).ok()),
        ..Default::default()
    }
}

/// Identify reads that copy out a whole table, including infrequent unfiltered exports.
pub fn workload_export<P, C, V, W, T>(
    workload: Option<&culprit_model::workload::Workload<P, C, V, W, T>>,
    q: &culprit_model::workload::QueryStat<P, C, V, W, T>,
) -> bool {
    let lower = q.text.to_ascii_lowercase();
    if lower.contains("sql_no_cache") {
        return true;
    }
    let unfiltered = !lower.contains(" where ") && !lower.contains(" limit ") && !lower.contains(" top ");
    // A few a day at the pace it ran: a burst's own total, never spread over the window.
    let few_a_day = workload
        .filter(|w| w.measurement_hours().is_some_and(|hours| hours >= culprit_model::workload::PER_DAY_MIN_HOURS))
        .and_then(|w| w.rate_per_day_of(q, q.executions))
        .is_some_and(|d| d <= 4.0);
    unfiltered && few_a_day
}

/// A numeric workload measurement whose label is supplied by its diagnosis.
pub fn number(key: &str, value: f64, unit: culprit_model::Unit) -> crate::MetricEvidence {
    crate::MetricEvidence {
        key: Some(culprit_model::MetricKey::parse(key).expect("declared check metric")),
        value: crate::MetricValue::Number { value, unit },
    }
}

pub struct QueryImpact {
    pub share: f64,
    /// Database time a day, when the window is long enough to say so without extrapolating.
    pub per_day_ms: Option<f64>,
}

pub fn query_impact<P, C, V, W, T>(
    workload: &Workload<P, C, V, W, T>,
    queries: &[&QueryStat<P, C, V, W, T>],
) -> Option<QueryImpact> {
    if queries.is_empty() {
        return None;
    }
    let total_ms: f64 = queries.iter().map(|q| q.total_time_ms).sum();
    // Each statement's share as every surface states it (`Workload::statement_share`): over Culprit's scans where they
    // measured it, otherwise weighed as the source allows (a plan cached for a month against one compiled an hour ago).
    let share: f64 = queries.iter().map(|q| workload.statement_share(q)).sum();
    let per_day_ms = if queries.iter().any(|q| workload.scans_of(q).is_some()) {
        // What the scans measured a day, beside the others' a day over the window.
        let days: Vec<f64> = queries.iter().filter_map(|q| workload.statement_time_per_day(q)).collect();
        (!days.is_empty()).then(|| days.iter().sum())
    } else {
        // A day's worth only of runs that came that way: a burst's or a single run's time spread over the window is a
        // rate it never ran at.
        workload.per_day_measured(total_ms).filter(|_| queries.iter().any(|q| workload.runs_per_day_of(q).is_some()))
    };
    Some(QueryImpact { share: share.min(1.0), per_day_ms })
}

/// Rate of a portion of measured statement totals without extrapolating short bursts.
pub fn rate_per_day_of<P, C, V, W, T>(
    w: &Workload<P, C, V, W, T>,
    queries: &[&QueryStat<P, C, V, W, T>],
    value: f64,
) -> Option<f64> {
    let (time, runs): (f64, f64) = queries.iter().fold((0.0, 0.0), |(t, r), q| (t + q.total_time_ms, r + q.executions));
    if queries.is_empty() {
        return w.rate_per_day(value);
    }
    queries
        .iter()
        .map(|q| {
            let part = match (time > 0.0, runs > 0.0) {
                (true, _) => q.total_time_ms / time,
                (false, true) => q.executions / runs,
                _ => 1.0 / queries.len() as f64,
            };
            w.rate_per_day_of(q, value * part)
        })
        .sum()
}

/// Grade the share and its amount over the same observed workload basis.
pub fn severity_for_statement_share<P, C, V, W, T>(
    workload: &Workload<P, C, V, W, T>,
    queries: &[&QueryStat<P, C, V, W, T>],
    share: f64,
) -> culprit_model::Severity {
    use crate::evidence::{severity_for_amount, severity_for_share, severity_for_workload_time};
    if let Some(span) = queries.iter().find_map(|query| workload.scans_of(query)) {
        return severity_for_share(share).min(severity_for_amount(span.per_day(span.workload_time_ms) * share));
    }
    let time = share * workload.total_time_ms;
    severity_for_workload_time(Some(workload), rate_per_day_of(workload, queries, time), time, share)
}

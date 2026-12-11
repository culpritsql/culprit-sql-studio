//! Measured statement impact and wording shared by workload diagnoses.

use std::collections::BTreeSet;

use crate::{Evidence, ImpactEvidence, ScoreBasis};
use culprit_model::finding::{Finding, QueryRef};
use culprit_model::i18n::{Message, MessageValue};
use culprit_model::plan::MATERIAL_MS;
use culprit_model::snapshot_options::SnapshotOptions;
use culprit_model::span::{SpanLength, last_span, last_span_message, span_length, span_words_message};
use culprit_model::workload::{QueryStat, ScanSpan, Workload};
use culprit_model::{Profile, Severity, WorkloadKind, format, message, t};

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

/// "once", never "1 times": a count of runs in a sentence.
pub fn times(n: f64) -> String {
    let n = n.round();
    t!("support.times", n = n, count = format::count(n))
}

/// "about 48K times a day".
pub fn about_a_day(per_day: f64) -> String {
    t!("support.runs.per_day", times = times(per_day))
}

/// "48K times in the last 6 days".
pub fn times_in(runs: f64, window: String) -> String {
    t!("support.runs.in", times = times(runs), window = window)
}

/// "about 48K times a day" over a day or more of history, otherwise the real count: extrapolating 35 minutes to a day
/// misleads, and so does "0.2 times a day" for one run in six days.
pub fn runs_phrase<P, C, V, W, T>(workload: Option<&Workload<P, C, V, W, T>>, executions: f64) -> String {
    match workload {
        Some(w)
            if w.measurement_hours().is_some_and(|hours| hours >= 20.0)
                && w.per_day(executions).is_some_and(|runs| runs < 1.0) =>
        {
            times_in(executions, w.window_phrase())
        }
        Some(w) if w.measurement_hours().is_some_and(|hours| hours >= 20.0) => {
            about_a_day(w.per_day(executions).expect("a measured positive window"))
        }
        // A window nobody can date (a log without timestamps, counters with no reset time) isn't "1 minute".
        Some(w) if w.window_unknown() => {
            t!("support.runs.over", times = times(executions), window = w.window_phrase())
        }
        Some(w) => times_in(executions, culprit_model::span::span_words(w.measurement_hours().unwrap_or_default())),
        None => times(executions),
    }
}

/// How often statement `q` ran, said whole for a title or a sentence that names no window after it: "30K times on Oct
/// 17 at 10:17 UTC" for a burst, "120K times on Oct 11 and Oct 17" for runs on a few days, "about 4.2K times a day"
/// where its runs came that way, otherwise [`runs_phrase`]'s count and window ("4.0K times in 2 hours").
pub fn runs_of<P, C, V, W, T>(workload: Option<&Workload<P, C, V, W, T>>, q: &QueryStat<P, C, V, W, T>) -> String {
    let Some(w) = workload else { return times(q.executions) };
    let cadence = w.cadence(q);
    // On a source of running totals, what Culprit's scans measured where they did: "about 31K times a day over 89
    // hours of Culprit's scans".
    if let Some(s) = w.scans_of(q).filter(|_| !matches!(cadence, culprit_model::workload::Cadence::Burst { .. })) {
        let per_day = s.per_day(s.runs);
        return if per_day >= 1.0 {
            t!("support.runs.per_day_over", times = times(per_day), span = s.phrase())
        } else {
            t!("support.runs.over", times = times(s.runs), window = s.phrase())
        };
    }
    match (&cadence, cadence.when()) {
        (culprit_model::workload::Cadence::Burst { runs, .. }, Some(when)) => {
            t!("support.runs.when", times = times(*runs), when = when)
        }
        (
            culprit_model::workload::Cadence::Daily(per_day)
            | culprit_model::workload::Cadence::DailyWithin { per_day, .. },
            when,
        ) => match when {
            Some(when) => t!("support.runs.per_day_when", times = times(*per_day), when = when),
            None => about_a_day(*per_day),
        },
        _ => runs_phrase(workload, q.executions),
    }
}

/// A total wait to the second under an hour: "1 min 29 s", where `format::duration` would round 88,960 ms down to
/// "1 min" next to an average that says otherwise, and 152 s up to "3 min".
pub fn total_wait(ms: f64) -> String {
    let seconds = (ms / 1_000.0).round();
    if !(60.0..3_600.0).contains(&seconds) {
        return format::duration(ms);
    }
    let (minutes, rest) = ((seconds / 60.0).floor(), seconds % 60.0);
    if rest == 0.0 { format!("{minutes:.0} min") } else { format!("{minutes:.0} min {rest:.0} s") }
}

pub fn runs_of_all<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    queries: &[&QueryStat<P, C, V, W, T>],
) -> String {
    let runs: f64 = queries.iter().map(|q| q.executions).sum();
    match (queries, workload) {
        ([q], _) => runs_of(workload, q),
        (_, Some(w))
            if w.measurement_hours().is_some_and(|hours| hours >= culprit_model::workload::PER_DAY_MIN_HOURS)
                && queries.iter().any(|q| w.runs_per_day_of(q).is_none()) =>
        {
            times_in(runs, w.window_phrase())
        }
        _ => runs_phrase(workload, runs),
    }
}

/// Rate at the pace this statement ran. A short burst must meet the threshold in whole counted runs.
pub fn at_least_per_day<P, C, V, W, T>(
    w: &Workload<P, C, V, W, T>,
    q: &QueryStat<P, C, V, W, T>,
    total: f64,
    per_day: f64,
) -> bool {
    if w.window_unknown() {
        return false;
    }
    rate_per_day_of(w, &[q], total).is_some_and(|r| r >= per_day)
        || (w.measurement_hours().is_some_and(|hours| hours > 0.0)
            && w.measurement_hours().is_some_and(|hours| hours <= 24.0)
            && total >= per_day)
}

pub fn statement_runs<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    q: &QueryStat<P, C, V, W, T>,
) -> (String, String) {
    let Some(w) = workload else { return (times(q.executions), String::new()) };
    let cadence = w.cadence(q);
    let when = match (cadence.when(), &cadence) {
        (Some(when), culprit_model::workload::Cadence::Burst { .. }) => format!(", {when}"),
        (Some(when), _) => format!(" {when}"),
        (None, _) => String::new(),
    };
    let count = match cadence {
        culprit_model::workload::Cadence::Daily(per_day)
        | culprit_model::workload::Cadence::DailyWithin { per_day, .. } => about_a_day(per_day),
        culprit_model::workload::Cadence::Burst { runs, .. } => times(runs),
        // The window the sentence names holds them.
        culprit_model::workload::Cadence::Counted(runs)
            if w.measurement_hours().is_some_and(|hours| hours >= culprit_model::workload::PER_DAY_MIN_HOURS) =>
        {
            times(runs)
        }
        culprit_model::workload::Cadence::Counted(runs) => runs_phrase(workload, runs),
    };
    (count, when)
}

pub fn scans_sentence<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    q: &QueryStat<P, C, V, W, T>,
    of: &str,
) -> Option<String> {
    let w = workload?;
    let s = w.scans_of(q)?;
    // Runs that came in bursts within the scans are said by when they came, never a rate a day: "It ran 750 times at
    // 5.4 ms on average, on Oct 11, 15:51–15:55 UTC: 3% of all database time in 37 hours of Culprit's own scans".
    let mean = format::duration(s.mean_ms().unwrap_or(q.mean_time_ms));
    let (share, span, totals) = (format::percent(s.share()), s.length(), w.totals_beside(q, &s));
    let average = |runs: f64| if runs > 1.0 { "yes" } else { "no" };
    if let Some(when) = Some(w.cadence(q)).filter(|c| c.is_burst()).and_then(|c| c.when()) {
        let (times, average) = (times(q.executions), average(q.executions));
        return Some(match totals {
            Some(totals) => t!(
                "support.scans.burst_totals",
                times = times,
                mean = mean,
                average = average,
                when = when,
                share = share,
                of = of,
                span = span,
                totals = totals
            ),
            None => t!(
                "support.scans.burst",
                times = times,
                mean = mean,
                average = average,
                when = when,
                share = share,
                of = of,
                span = span
            ),
        });
    }
    let per_day = s.per_day(s.runs);
    let runs = if per_day >= 1.0 { about_a_day(per_day) } else { times(s.runs) };
    let average = average(s.runs);
    Some(match totals {
        Some(totals) => t!(
            "support.scans.steady_totals",
            runs = runs,
            mean = mean,
            average = average,
            span = span,
            share = share,
            of = of,
            totals = totals
        ),
        None => {
            t!("support.scans.steady", runs = runs, mean = mean, average = average, span = span, share = share, of = of)
        }
    })
}

pub fn slow_log_only<P, C, V, W, T>(workload: Option<&Workload<P, C, V, W, T>>) -> bool {
    workload.is_some_and(|w| w.kind() == Some(WorkloadKind::SlowLog))
}

/// The database's time a day over Culprit's scans, where they measured one of `queries` (`Workload::scans_of`): what
/// a share of database time over them is a share of. `None` where none of them is read by the scans.
pub fn scans_time_per_day<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    queries: &[&QueryStat<P, C, V, W, T>],
) -> Option<f64> {
    let w = workload?;
    queries.iter().find_map(|q| w.scans_of(q)).map(|s| s.per_day(s.workload_time_ms))
}

/// Whether statement `q`'s runs came in bursts (`Cadence::Burst`): said by when they came, graded on their total.
pub fn ran_in_bursts<P, C, V, W, T>(workload: Option<&Workload<P, C, V, W, T>>, q: &QueryStat<P, C, V, W, T>) -> bool {
    workload.is_some_and(|w| w.cadence(q).is_burst())
}

/// The hours `severity_for_recent_time` rates statement `q`'s recent time over: `hours`, or for runs that came in
/// bursts at least a day, so their total is never extrapolated to a day it didn't run.
pub fn burst_hours<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    q: &QueryStat<P, C, V, W, T>,
    hours: f64,
) -> f64 {
    if ran_in_bursts(workload, q) { hours.max(24.0) } else { hours }
}

/// Severity for a finding from the database time behind it (`time_ms` in the workload's window, `share` of all of it).
pub fn severity_for_time<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    time_ms: f64,
    share: f64,
) -> Severity {
    let a_day = workload.and_then(|w| w.rate_per_day(time_ms));
    crate::evidence::severity_for_workload_time(workload, a_day, time_ms, share)
}

/// [`severity_for_time`] for time spent by statements (`time_ms` of `queries`' time), graded at the pace their runs
/// came (`rate_per_day_of`): a burst on its total, never extrapolated to a day.
pub fn severity_for_time_of<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    queries: &[&QueryStat<P, C, V, W, T>],
    time_ms: f64,
    share: f64,
) -> Severity {
    let a_day = workload.and_then(|w| rate_per_day_of(w, queries, time_ms));
    crate::evidence::severity_for_workload_time(workload, a_day, time_ms, share)
}

/// [`severity_for_time_of`] for a share of all the workload's database time spent by `queries`.
pub fn severity_for_share_of<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    queries: &[&QueryStat<P, C, V, W, T>],
    share: f64,
) -> Severity {
    let total = workload.map_or(0.0, |w| w.total_time_ms);
    severity_for_time_of(workload, queries, share * total, share)
}

/// The grade of `queries`' whole impact ([`query_impact`]).
pub fn severity_for_impact<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    queries: &[&QueryStat<P, C, V, W, T>],
    impact: &QueryImpact,
) -> Severity {
    match workload {
        Some(w) => severity_for_statement_share(w, queries, impact.share),
        None => severity_for_share_of(None, queries, impact.share),
    }
}

/// The amount alone of [`severity_for_statement_share`]: what `share` of database time spent by `queries` comes to a
/// day, on the basis their share is on, graded as `severity_for_time` grades an amount.
pub fn amount_severity_of<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    queries: &[&QueryStat<P, C, V, W, T>],
    share: f64,
) -> Severity {
    match scans_time_per_day(workload, queries) {
        Some(a_day) => crate::evidence::severity_for_amount(a_day * share),
        None => {
            let total = workload.map_or(0.0, |w| w.total_time_ms);
            severity_for_time_of(workload, queries, share * total, 1.0)
        }
    }
}

/// Measured workload supporting a query-driven index change, shared by checks and the advisor. Reuse the
/// existing amount bar and plan materiality bar: fast reads can still matter through sustained aggregate cost.
pub fn index_work_is_material<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    complete_workload: bool,
    queries: &[&QueryStat<P, C, V, W, T>],
) -> bool {
    let Some(w) = workload else { return false };
    let current: Vec<_> =
        queries.iter().copied().filter(|q| !crate::evidence::query_is_history(w, q, complete_workload)).collect();
    let Some(impact) = query_impact(w, &current) else { return false };
    amount_severity_of(Some(w), &current, impact.share) >= Severity::Medium
        || current.iter().any(|q| q.executions > 0.0 && w.statement_mean_ms(q) >= MATERIAL_MS)
}

/// Absolute query cost and its period on the same basis as the share. Mixed scan intervals cannot honestly be
/// added into a single measured total; in that case retain the individual evidence rather than inventing a period.
pub fn query_cost_context<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    queries: &[&QueryStat<P, C, V, W, T>],
) -> Option<String> {
    query_cost_message(workload, queries).map(|message| message.render())
}

pub fn query_cost_message<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    queries: &[&QueryStat<P, C, V, W, T>],
) -> Option<Message> {
    let w = workload?;
    let impact = query_impact(w, queries)?;
    // What the time is of: all database time, or only the runs the slow query log kept.
    let of = if slow_log_only(Some(w)) { "slow_log" } else { "database" };
    let said = |time: f64, span: Message| {
        message!(
            "support.cost.time_over",
            time = MessageValue::Duration(time),
            of = MessageValue::keyword(of),
            span = span,
            share = MessageValue::Percent(impact.share)
        )
    };
    if queries.iter().any(|q| w.scans_of(q).is_some()) {
        if queries.len() != 1 {
            return None;
        }
        let scans = w.scans_of(queries[0])?;
        Some(said(scans.time_ms, scans.phrase_message()))
    } else {
        // Plan-cache shares can weight entries with different ages. Their raw totals are not an amount over one
        // common interval, so keep their existing per-entry evidence rather than manufacture a matching total.
        if w.hourly_time_ms.is_some() {
            return None;
        }
        Some(said(queries.iter().map(|q| q.total_time_ms).sum(), w.window_message()))
    }
}

pub fn query_refs<P, C, V, W, T>(queries: &[&QueryStat<P, C, V, W, T>]) -> Vec<QueryRef> {
    queries.iter().map(|q| QueryRef { id: q.id.clone(), plan_node: None, note: None }).collect()
}

/// The distinct statements behind the top three active findings.
pub fn top_queries<'a, P, C, V, W, T, F: 'a>(
    workload: Option<&'a Workload<P, C, V, W, T>>,
    findings: impl IntoIterator<Item = &'a Finding<F>>,
) -> Vec<&'a QueryStat<P, C, V, W, T>> {
    let Some(w) = workload else { return Vec::new() };
    let ids: BTreeSet<&str> = findings
        .into_iter()
        .filter(|f| f.is_actionable())
        .take(3)
        .flat_map(|f| f.queries.iter().map(|q| q.id.as_str()))
        .collect();
    w.queries.iter().filter(|q| ids.contains(q.id.as_str())).collect()
}

/// Absolute cost of the same distinct statements the top-findings share counts.
pub fn top_findings_cost<'a, P, C, V, W, T, F: 'a>(
    workload: Option<&'a Workload<P, C, V, W, T>>,
    findings: impl IntoIterator<Item = &'a Finding<F>>,
) -> Option<String> {
    top_findings_cost_message(workload, findings).map(|message| message.render())
}

pub fn top_findings_cost_message<'a, P, C, V, W, T, F: 'a>(
    workload: Option<&'a Workload<P, C, V, W, T>>,
    findings: impl IntoIterator<Item = &'a Finding<F>>,
) -> Option<Message> {
    query_cost_message(workload, &top_queries(workload, findings))
}

/// Share of database time behind the top three active findings: their distinct queries, each counted once, so
/// two findings about the same query don't double it.
pub fn top_findings_share<'a, P, C, V, W, T, F: 'a>(
    workload: Option<&'a Workload<P, C, V, W, T>>,
    findings: impl IntoIterator<Item = &'a Finding<F>>,
) -> Option<f64> {
    let w = workload?;
    let queries = top_queries(Some(w), findings);
    if queries.is_empty() {
        return None;
    }
    let share: f64 = queries
        .iter()
        .map(|q| if w.scans_of(q).is_some() { w.statement_share(q) } else { w.share(q.total_time_ms) })
        .sum();
    Some(share.min(1.0))
}

/// What the share behind the top three active findings ([`top_findings_share`]) is over, when Culprit's scans measured
/// every statement behind them: "89 hours of Culprit's scans". `None` otherwise: it is over the workload's window.
pub fn top_findings_scans_message<'a, P, C, V, W, T, F: 'a>(
    workload: Option<&'a Workload<P, C, V, W, T>>,
    findings: impl IntoIterator<Item = &'a Finding<F>>,
) -> Option<Message> {
    let w = workload?;
    let spans: Option<Vec<ScanSpan>> = top_queries(Some(w), findings).iter().map(|q| w.scans_of(q)).collect();
    spans?.into_iter().max_by(|a, b| a.hours.total_cmp(&b.hours)).map(|s| s.phrase_message())
}

/// "the last 7 days" for windowed history, "the 35 minutes since statistics were reset" for cumulative counters.
pub fn window_phrase<P, C, V, W, T>(workload: &Workload<P, C, V, W, T>) -> String {
    workload.window_phrase()
}

/// The window a summary names: the one the scan asked for. An engine whose retained interval history keeps whole
/// intervals can read up to an interval more than requested, and names the rounding via `interval_window_key`.
pub fn summary_window_with<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    options: Option<&SnapshotOptions>,
    profile: impl FnOnce() -> &'static Profile,
    interval_window_key: Option<culprit_model::i18n::CatalogKey<'static>>,
) -> Option<Message> {
    let w = workload?;
    let asked = options.map(|o| f64::from(o.window_in_minutes()) / 60.0);
    let Some(asked) = asked.filter(|a| {
        w.is_windowed()
            && profile().rounds_windowed_workload_to_intervals()
            && w.measurement_hours().is_some_and(|hours| hours > *a)
            && w.measurement_hours().is_some_and(|hours| hours <= a + 1.5)
    }) else {
        return Some(w.window_message());
    };
    use SpanLength::{Days, Hours, Minutes};
    let (said, covered) = (span_length(asked), span_length(w.measurement_hours().unwrap_or_default()));
    let window = last_span_message(asked);
    if said == covered {
        return Some(window);
    }
    let Some(key) = interval_window_key else {
        return Some(window);
    };
    // "7" after "6 hours"; the unit too when it differs (in its unit, or one against several).
    let covered = match (said, covered) {
        (Days(a), Days(n)) | (Hours(a), Hours(n)) | (Minutes(a), Minutes(n)) if (a == 1.0) == (n == 1.0) => {
            MessageValue::Digits(n.to_string())
        }
        _ => span_words_message(w.measurement_hours().unwrap_or_default()).into(),
    };
    Some(Message::catalog(key, &[("window", window.into()), ("covered", covered)]))
}

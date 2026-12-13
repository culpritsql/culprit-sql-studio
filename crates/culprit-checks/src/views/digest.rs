//! Portable scan digest assembly: counts, finding deltas, day-over-day workload comparisons,
//! heaviest queries, index advice capping, and deadlock pattern grouping.

use std::collections::{BTreeMap, BTreeSet};

use culprit_check_kit::statement_handle::query_handle;
use culprit_model::{
    CheckId, Environment, Severity, SnapshotBase, UtcInstant,
    deadlock::{Deadlock, DeadlockPattern, DeadlockReport},
    dialect::GrammarProfile,
    finding::{Actionability, SubjectKind, VerificationBasis},
    format,
    identity::DatabaseIdentity,
    sql, t,
    time::MeasurementContext,
    workload::{QueryStat, Workload},
};

/// A statement this long is cut: enough to recognise it in a chat message, where the label says what it does.
pub const STATEMENT_CHARS: usize = 160;

const DAY: f64 = 24.0 * 3600.0;
/// The history starts on a bucket boundary, so a "2-day" window can begin a little after two days ago.
const SLACK: f64 = 1800.0;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DigestDayOutput {
    pub last_ms: f64,
    pub before_ms: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DigestCountsOutput {
    pub active: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub stopped: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DigestFindingOutput<B = ()> {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub actionability: Actionability,
    pub verification_basis: VerificationBasis,
    pub db_time_share: Option<f64>,
    pub impact: String,
    pub was: Option<Severity>,
    pub also: Vec<String>,
    pub count: Option<f64>,
    pub count_since: Option<f64>,
    pub check: String,
    pub queries: Vec<String>,
    pub plan_baseline: Option<B>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DigestChangesOutput<B = ()> {
    pub taken_at: String,
    pub new: Vec<DigestFindingOutput<B>>,
    pub fixed: Vec<DigestFindingOutput<B>>,
    pub worse: Vec<DigestFindingOutput<B>>,
    pub again: Vec<DigestFindingOutput<B>>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DigestTopQueryOutput {
    pub id: String,
    pub label: String,
    pub statement: String,
    pub tables: Vec<String>,
    pub object: Option<String>,
    pub db_time_share: Option<f64>,
    pub total_ms: f64,
    pub runs: f64,
    pub mean_ms: f64,
    pub stopped: bool,
    pub findings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DigestIndexCreateOutput {
    pub table: String,
    pub keys: Vec<String>,
    pub include: Vec<String>,
    pub source: String,
    pub reason: String,
    pub db_time_share: Option<f64>,
    pub sql: Option<culprit_model::SuggestedSql>,
    pub finding: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DigestIndexDropOutput {
    pub kind: String,
    pub table: String,
    pub index: String,
    pub keys: Vec<String>,
    pub other: Option<String>,
    pub size_bytes: Option<f64>,
    pub reason: String,
    pub sql: Option<culprit_model::SuggestedSql>,
    pub finding: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DigestIndexAdviceOutput {
    pub create: Vec<DigestIndexCreateOutput>,
    pub create_total: u32,
    pub drop: Vec<DigestIndexDropOutput>,
    pub drop_total: u32,
    pub counters: String,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DigestDeadlockPatternOutput {
    pub pattern: String,
    pub label: String,
    pub count: u32,
    pub latest_at: Option<String>,
    pub tables: Vec<String>,
    pub statements: Vec<String>,
    pub lock_modes: Vec<String>,
    pub headline: String,
    pub fix: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DigestDeadlocksOutput {
    pub count: Option<u32>,
    pub counted: Option<f64>,
    pub counted_since: Option<String>,
    pub since_hours: Option<f64>,
    pub source: Option<String>,
    pub latest_at: Option<String>,
    pub new_since: Option<u32>,
    pub patterns: Vec<DigestDeadlockPatternOutput>,
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DigestOutput<B = ()> {
    pub identity: Option<DatabaseIdentity>,
    pub measurement: Option<MeasurementContext>,
    pub connection: String,
    pub server: String,
    pub database: String,
    pub environment: Option<String>,
    pub taken_at: String,
    pub server_started_at: Option<String>,
    pub window: Option<String>,
    pub headline: String,
    pub database_time: Option<String>,
    pub day: Option<DigestDayOutput>,
    pub counts: DigestCountsOutput,
    pub since: Option<DigestChangesOutput<B>>,
    pub top: Vec<DigestFindingOutput<B>>,
    pub findings: Vec<DigestFindingOutput<B>>,
    pub top_queries: Vec<DigestTopQueryOutput>,
    pub index_advice: DigestIndexAdviceOutput,
    pub deadlocks: DigestDeadlocksOutput,
}

/// Portable summary of a finding supplied by the caller.
pub struct DigestFindingInput<'a, B = ()> {
    pub id: &'a str,
    pub title: &'a str,
    pub severity: Severity,
    pub actionability: Actionability,
    pub verification_basis: VerificationBasis,
    pub inactive: bool,
    pub subject_kind: SubjectKind,
    pub subject_name: &'a str,
    pub db_time_share: Option<f64>,
    pub impact_label: &'a str,
    pub check: &'a CheckId,
    pub queries: Vec<&'a str>,
    pub event_count: Option<f64>,
    pub plan_baseline: Option<&'a B>,
}

impl<B> DigestFindingInput<'_, B> {
    pub fn is_actionable(&self) -> bool {
        !self.inactive && self.actionability.is_actionable()
    }
}

/// Caller-verified comparison outcomes against an established prior scan.
#[derive(Default)]
pub struct ComparisonEvidence {
    pub assessed_absences: BTreeSet<usize>,
    pub repeated_events: BTreeMap<usize, f64>,
}

pub struct DigestBaseline<B = ()> {
    pub taken_at: String,
    pub findings: Vec<DigestFindingOutput<B>>,
}

pub struct DigestComposeInput<'a, B = ()> {
    pub base: &'a SnapshotBase,
    pub findings: &'a [DigestFindingInput<'a, B>],
    pub headline: &'a str,
    pub measurement: Option<MeasurementContext>,
    pub comparison: ComparisonEvidence,
    pub baseline: Option<DigestBaseline<B>>,
    pub top_queries: Vec<DigestTopQueryOutput>,
    pub index_advice: DigestIndexAdviceOutput,
    pub deadlocks: DigestDeadlocksOutput,
    pub top: usize,
}

pub struct DigestQueryCandidate<'a, P, C, V, W, T> {
    pub query: &'a QueryStat<P, C, V, W, T>,
    pub is_history: bool,
    pub stopped: bool,
    pub statement_share: f64,
    pub statement_mean_ms: f64,
}

pub fn compose<B: Clone>(input: DigestComposeInput<'_, B>) -> DigestOutput<B> {
    let base = input.base.fields();
    let day = base.workload.as_ref().and_then(day_over_day);
    let active: Vec<&DigestFindingInput<'_, B>> = input.findings.iter().filter(|f| f.is_actionable()).collect();
    let count = |s: Severity| active.iter().filter(|f| f.severity == s).count() as u32;
    let since = input.baseline.map(|baseline| {
        let before = baseline.findings;
        let was = |id: &str| before.iter().find(|f| f.id == id);
        DigestChangesOutput {
            taken_at: baseline.taken_at,
            new: active
                .iter()
                .filter(|f| {
                    was(f.id).is_none_or(|before| !before.actionability.is_actionable() && f.event_count.is_none())
                })
                .take(input.top)
                .map(|f| finding_item(f, None))
                .collect(),
            fixed: before
                .iter()
                .enumerate()
                .filter(|(index, _)| input.comparison.assessed_absences.contains(index))
                .take(input.top)
                .map(|(_, f)| f.clone())
                .collect(),
            // Native-qualified event increases are reported separately in `again`.
            worse: active
                .iter()
                .filter(|f| f.event_count.is_none())
                .filter_map(|f| {
                    was(f.id)
                        .filter(|b| b.actionability.is_actionable() && f.severity > b.severity)
                        .map(|b| finding_item(f, Some(b.severity)))
                })
                .take(input.top)
                .collect(),
            again: active
                .iter()
                .enumerate()
                .filter_map(|(index, f)| {
                    let since = *input.comparison.repeated_events.get(&index)?;
                    Some(DigestFindingOutput { count_since: Some(since), ..finding_item(f, None) })
                })
                .take(input.top)
                .collect(),
        }
    });
    DigestOutput {
        identity: base.identity.clone(),
        measurement: input.measurement,
        connection: base.connection.clone(),
        server: base.server.product.clone(),
        database: base.server.database.clone(),
        environment: Some(environment_name(base.environment).to_string()),
        taken_at: base.taken_at.as_str().to_owned(),
        server_started_at: base.server.started_at.clone(),
        window: base.workload.as_ref().map(|workload| {
            t!("view.dashboard.coverage", source = workload.source_name(), window = workload.window_phrase())
        }),
        headline: input.headline.to_owned(),
        database_time: day.as_ref().map(day_sentence),
        day,
        counts: DigestCountsOutput {
            active: active.len() as u32,
            high: count(Severity::High),
            medium: count(Severity::Medium),
            low: count(Severity::Low),
            stopped: input.findings.iter().filter(|f| f.inactive).count() as u32,
        },
        since,
        top: grouped(&active, input.top),
        findings: input.findings.iter().filter(|f| !f.inactive).map(|f| finding_item(f, None)).collect(),
        top_queries: input.top_queries,
        index_advice: input.index_advice,
        deadlocks: input.deadlocks,
    }
}

/// Keep complete SQL tokens from this digest's already projected workload.
pub fn one_line(text: &str, grammar: &GrammarProfile) -> String {
    sql::scanner::one_line_template(text, grammar, STATEMENT_CHARS)
}

/// The `n` application queries that use the most database time, ranked active-first then by share.
pub fn heaviest_queries<P, C, V, W, T, B>(
    mut candidates: Vec<DigestQueryCandidate<'_, P, C, V, W, T>>,
    active: &[&DigestFindingInput<'_, B>],
    total_time_ms: f64,
    grammar: &GrammarProfile,
    n: usize,
) -> Vec<DigestTopQueryOutput> {
    candidates.retain(|c| c.query.total_time_ms > 0.0);
    candidates.sort_by(|a, b| a.is_history.cmp(&b.is_history).then(b.statement_share.total_cmp(&a.statement_share)));
    candidates
        .into_iter()
        .take(n)
        .map(|c| {
            let q = c.query;
            DigestTopQueryOutput {
                id: q.id.clone(),
                label: query_handle(q),
                statement: one_line(&q.text, grammar),
                tables: sql::tables_in_for_grammar(&q.text, grammar),
                object: q.object_name.clone(),
                db_time_share: (total_time_ms > 0.0).then(|| c.statement_share.min(1.0)),
                total_ms: q.total_time_ms,
                runs: q.executions,
                mean_ms: c.statement_mean_ms,
                stopped: c.stopped,
                findings: active
                    .iter()
                    .filter(|f| {
                        (f.subject_kind == SubjectKind::Query && f.subject_name == q.id)
                            || f.queries.iter().any(|id| *id == q.id)
                    })
                    .map(|f| f.id.to_string())
                    .collect(),
            }
        })
        .collect()
}

/// Cap index creation and drop lists at `top`, preserving total counts before truncation.
pub fn compose_index_advice(
    mut create: Vec<DigestIndexCreateOutput>,
    mut drop: Vec<DigestIndexDropOutput>,
    counters: String,
    notes: Vec<String>,
    top: usize,
) -> DigestIndexAdviceOutput {
    let (create_total, drop_total) = (create.len() as u32, drop.len() as u32);
    create.truncate(top);
    drop.truncate(top);
    DigestIndexAdviceOutput { create, create_total, drop, drop_total, counters, notes }
}

pub fn pattern_name(p: DeadlockPattern) -> &'static str {
    match p {
        DeadlockPattern::KeyLookup => "key-lookup",
        DeadlockPattern::LockConversion => "lock-conversion",
        DeadlockPattern::OppositeOrder => "opposite-order",
        DeadlockPattern::LockEscalation => "lock-escalation",
        DeadlockPattern::Parallelism => "parallelism",
        DeadlockPattern::Cycle => "cycle",
    }
}

/// The scan's deadlocks, one entry per pattern on the same tables, and how many came after `previous_at`.
pub fn deadlocks(
    report: Option<&DeadlockReport>,
    missing_note: Option<String>,
    previous_at: Option<&str>,
    top: usize,
    preview: impl Fn(&str) -> String,
) -> DigestDeadlocksOutput {
    projected_deadlocks(report, report, missing_note, previous_at, top, preview)
}

/// Group by the original evidence. Distinct tables can share a display placeholder.
pub fn projected_deadlocks(
    report: Option<&DeadlockReport>,
    original: Option<&DeadlockReport>,
    missing_note: Option<String>,
    previous_at: Option<&str>,
    top: usize,
    preview: impl Fn(&str) -> String,
) -> DigestDeadlocksOutput {
    let Some(d) = report else {
        return DigestDeadlocksOutput {
            note: Some(missing_note.unwrap_or_else(|| t!("view.digest.deadlocks.none_exposed"))),
            ..DigestDeadlocksOutput::default()
        };
    };
    if !d.has_database_scope() {
        return DigestDeadlocksOutput {
            source: Some(d.source.clone()).filter(|source| !source.is_empty()),
            note: Some(
                std::iter::once(t!("evidence.deadlocks.database_scope"))
                    .chain(d.note.clone())
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            ..DigestDeadlocksOutput::default()
        };
    }
    let unknown = d.deadlocks.is_empty() && (d.counted.is_some() || d.note.is_some());
    let at = |t: &Option<String>| t.as_deref().and_then(format::epoch_seconds);
    let after = previous_at.and_then(format::epoch_seconds);
    let mut groups: Vec<DigestDeadlockPatternOutput> = Vec::new();
    // Database membership belongs to the original source scope, never to participant labels.
    let ours: Vec<&Deadlock> = d.deadlocks.iter().collect();
    // Most recent first, so each group's first deadlock is its latest.
    let mut group_index = std::collections::BTreeMap::new();
    for (index, dl) in ours.iter().enumerate() {
        let source = original.and_then(|source| source.deadlocks.get(index)).unwrap_or(dl);
        let mut identities: Vec<_> = source.objects.iter().collect();
        identities.sort();
        let name = pattern_name(dl.pattern);
        let position = *group_index.entry((name, identities)).or_insert(groups.len());
        if let Some(g) = groups.get_mut(position) {
            g.count += 1;
            if at(&dl.at) > at(&g.latest_at) {
                g.latest_at = dl.at.clone();
            }
            continue;
        }
        let mut statements: Vec<String> = Vec::new();
        for p in &dl.processes {
            if let Some(text) = p.statement.as_deref().map(&preview).filter(|t| !t.is_empty())
                && !statements.contains(&text)
                && statements.len() < 2
            {
                statements.push(text);
            }
        }
        let mut lock_modes: Vec<String> = Vec::new();
        for mode in dl.processes.iter().filter_map(|p| p.wait_mode.clone()) {
            if !lock_modes.contains(&mode) {
                lock_modes.push(mode);
            }
        }
        let mut tables = dl.objects.clone();
        tables.sort();
        groups.push(DigestDeadlockPatternOutput {
            pattern: name.into(),
            label: dl.pattern.label(),
            count: 1,
            latest_at: dl.at.clone(),
            tables,
            statements,
            lock_modes,
            headline: dl.headline.clone(),
            fix: dl.fixes.first().map(|f| f.title.clone()),
        });
    }
    groups.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| at(&b.latest_at).partial_cmp(&at(&a.latest_at)).unwrap_or(std::cmp::Ordering::Equal))
    });
    groups.truncate(top);
    DigestDeadlocksOutput {
        count: (!unknown).then_some(ours.len() as u32),
        counted: d.counted,
        counted_since: d.counted_since.clone(),
        since_hours: Some(d.since_hours),
        source: Some(d.source.clone()).filter(|s| !s.is_empty()),
        latest_at: ours.iter().filter_map(|x| x.at.clone()).max_by(|a, b| {
            at(&Some(a.clone())).partial_cmp(&at(&Some(b.clone()))).unwrap_or(std::cmp::Ordering::Equal)
        }),
        // Only deadlocks with a time can be placed before or after the previous scan.
        new_since: after.map(|after| ours.iter().filter(|x| at(&x.at).is_some_and(|t| t > after)).count() as u32),
        patterns: groups,
        note: d.note.clone(),
    }
}

/// The `top` most important findings, one per query, table or index: a query that is both chatty and waiting on locks
/// is one thing to look at, with the other finding's title in `also`.
fn grouped<B: Clone>(active: &[&DigestFindingInput<'_, B>], top: usize) -> Vec<DigestFindingOutput<B>> {
    type Group<'a, B> = (Option<(SubjectKind, &'a str)>, DigestFindingOutput<B>);
    let mut out: Vec<Group<'_, B>> = Vec::new();
    for f in active {
        let k = matches!(f.subject_kind, SubjectKind::Query | SubjectKind::Table | SubjectKind::Index)
            .then_some((f.subject_kind, f.subject_name));
        if let Some(group) = out.iter_mut().find(|(other, _)| k.is_some() && *other == k) {
            group.1.also.push(f.title.to_string());
        } else if out.len() < top {
            out.push((k, finding_item(f, None)));
        }
    }
    out.into_iter().map(|(_, item)| item).collect()
}

/// Database time in the last 24 hours and the 24 hours before, from the timeline. Buckets that straddle a cut count in
/// proportion. `None` without a timeline or under a day of it; no day before when the history is shorter than two.
pub fn day_over_day<P, C, V, W, T>(w: &Workload<P, C, V, W, T>) -> Option<DigestDayOutput> {
    let t = w.timeline.as_ref()?;
    let end = format::epoch_seconds(UtcInstant::parse(&t.end).ok()?.as_str())?;
    let mut starts: Vec<f64> = t.starts.iter().map(|s| format::epoch_seconds(s)).collect::<Option<_>>()?;
    let first = *starts.first()?;
    // The window can begin inside the first bucket; time before it was never counted.
    if let Some(from) = w.window_start.as_deref().and_then(format::epoch_seconds)
        && from > first
        && starts.get(1).is_none_or(|next| from < *next)
    {
        starts[0] = from;
    }
    let covered = end - starts[0];
    if covered < DAY - SLACK {
        return None;
    }
    // A day that holds a bucket with only a lower bound (a running total that fell without a reset) has no total to
    // state or compare.
    let within = |from: f64, to: f64| -> Option<f64> {
        let mut total = 0.0;
        for (i, &start) in starts.iter().enumerate() {
            let stop = starts.get(i + 1).copied().unwrap_or(end);
            let width = stop - start;
            let overlap = (stop.min(to) - start.max(from)).max(0.0);
            if width <= 0.0 || overlap <= 0.0 {
                continue;
            }
            if t.is_unknown(i) {
                return None;
            }
            total += t.time_ms.get(i).copied().flatten()? * overlap / width;
        }
        Some(total)
    };
    Some(DigestDayOutput {
        last_ms: within(end - DAY, end)?,
        before_ms: (covered >= 2.0 * DAY - SLACK).then(|| within(end - 2.0 * DAY, end - DAY)).flatten(),
    })
}

/// "Database time: 2.1 h in the last 24 hours, up 35% from the 24 hours before (1.6 h)."
pub fn day_sentence(d: &DigestDayOutput) -> String {
    let last = format::duration(d.last_ms);
    let Some(before) = d.before_ms else {
        return t!("view.digest.day.last_only", last = &last);
    };
    let then = format::duration(before);
    // Under a second either side, a ratio is noise.
    if before <= 0.0 || d.last_ms + before < 1_000.0 {
        return t!("view.digest.day.both_small", last = &last, before = &then);
    }
    let ratio = d.last_ms / before;
    let change = if ratio >= 2.0 {
        t!("view.digest.day.up_times", ratio = format!("{ratio:.1}"))
    } else if ratio >= 1.1 {
        t!("view.digest.day.up_percent", percent = format::percent(ratio - 1.0))
    } else if ratio <= 0.9 {
        t!("view.digest.day.down", percent = format::percent(1.0 - ratio))
    } else {
        t!("view.digest.day.about_same")
    };
    t!("view.digest.day.change", last = &last, change = &change, before = &then)
}

/// As connections spell it (`--env staging`).
pub fn environment_name(environment: Environment) -> &'static str {
    match environment {
        Environment::Production => "production",
        Environment::Staging => "staging",
        Environment::Development => "development",
        Environment::Local => "local",
    }
}

pub fn finding_item<B: Clone>(f: &DigestFindingInput<'_, B>, was: Option<Severity>) -> DigestFindingOutput<B> {
    DigestFindingOutput {
        plan_baseline: f.plan_baseline.cloned(),
        check: f.check.to_string(),
        queries: f.queries.iter().map(|id| (*id).to_string()).collect(),
        id: f.id.to_string(),
        title: f.title.to_string(),
        severity: f.severity,
        actionability: f.actionability,
        verification_basis: f.verification_basis,
        db_time_share: f.db_time_share,
        impact: f.impact_label.to_string(),
        was,
        also: Vec::new(),
        count: f.event_count,
        count_since: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::workload::Timeline;

    #[test]
    fn day_sentence_scales_across_regimes() {
        let up_times = day_sentence(&DigestDayOutput { last_ms: 60_000.0, before_ms: Some(20_000.0) });
        assert!(up_times.contains("3.0"), "{up_times}");
        let same = day_sentence(&DigestDayOutput { last_ms: 10_000.0, before_ms: Some(10_500.0) });
        assert!(same.contains("about the same"), "{same}");
        let last_only = day_sentence(&DigestDayOutput { last_ms: 2_400.0, before_ms: None });
        assert_eq!(last_only, "Database time: 2.4 s in the last 24 hours.");
    }

    #[test]
    fn day_over_day_rejects_unknown_bucket() {
        let mut w: Workload = Workload {
            population: None,
            population_catalog: None,
            source: "stats".into(),
            kind: None,
            windowed: true,
            log: None,
            window_start: Some("2026-01-01T00:00:00Z".into()),
            window_end: Some("2026-01-02T00:00:00Z".into()),
            window_hours: Some(24.0),
            total_time_ms: 0.0,
            total_cpu_ms: None,
            total_executions: 0.0,
            query_count: 0.0,
            queries: Vec::new(),
            timeline: Some(Timeline {
                starts: vec!["2026-01-01T00:00:00Z".into()],
                end: "2026-01-02T00:00:00Z".into(),
                time_ms: vec![Some(0.0)],
                executions: vec![Some(0.0)],
                ..Default::default()
            }),
            untracked_time_ms: None,
            hourly_time_ms: None,
            min_logged_ms: None,
            history_inputs: Vec::new(),
            counter_set: None,
            source_label: None,
        };
        assert_eq!(day_over_day(&w).unwrap().last_ms, 0.0);
        w.timeline.as_mut().unwrap().time_ms[0] = None;
        assert!(day_over_day(&w).is_none());
    }

    #[test]
    fn deadlocks_missing_and_unscoped_preserve_notes() {
        let missing = deadlocks(None, Some("Need permission.".into()), None, 5, |_| unreachable!());
        assert_eq!(missing.count, None);
        assert_eq!(missing.note.as_deref(), Some("Need permission."));

        let unscoped = DeadlockReport {
            source: "ring".into(),
            since_hours: 24.0,
            scope: None,
            deadlocks: vec![],
            counted: None,
            counted_since: None,
            note: Some("Instance-wide.".into()),
            lock_waits_logged: None,
            recent_only: false,
        };
        let out = deadlocks(Some(&unscoped), None, None, 5, |_| unreachable!());
        assert_eq!(out.count, None);
        assert!(out.note.as_deref().unwrap().contains("Instance-wide."));
    }
}

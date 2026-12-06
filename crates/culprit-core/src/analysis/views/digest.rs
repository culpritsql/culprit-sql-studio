//! The digest: one report, compared with the previous one when there is one, in the few facts a scheduled job posts.

use std::collections::{BTreeMap, BTreeSet};

use crate::analysis::checks::identities::{tuning_create_index_finding_id, tuning_drop_index_finding_id};
use crate::{
    CheckPlans, CleanupKind, DeadlockPattern, Digest, DigestChanges, DigestCounts, DigestDay, DigestDeadlockPattern,
    DigestDeadlocks, DigestFinding, DigestIndexAdvice, DigestIndexCreate, DigestIndexDrop, DigestTopQuery,
    EngineAccess, Finding, Report,
};
use culprit_model::finding::SubjectKind;
use culprit_model::{Environment, Profile, Severity, format, t};

pub fn digest_in(
    report: &Report,
    previous: Option<&Report>,
    top: usize,
    top_queries: usize,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
) -> crate::Result<Digest> {
    digest_with(report, previous, top, top_queries, (engine, plans))
}

fn digest_with(
    report: &Report,
    previous: Option<&Report>,
    top: usize,
    top_queries: usize,
    admitted: (EngineAccess, CheckPlans<'_>),
) -> crate::Result<Digest> {
    let baseline = previous.filter(|p| p.snapshot.report_comparison(&report.snapshot).allows_comparison()).map(|p| {
        let findings = p.findings.iter().filter(|f| !f.inactive).map(|f| item(f, None)).collect::<Vec<_>>();
        (crate::ScanReference::of(&p.snapshot), findings)
    });
    build(report, baseline, top, top_queries, admitted)
}

pub fn digest_since_in(
    report: &Report,
    previous: &Digest,
    top: usize,
    top_queries: usize,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
) -> crate::Result<Digest> {
    digest_since_with(report, previous, top, top_queries, (engine, plans))
}

fn digest_since_with(
    report: &Report,
    previous: &Digest,
    top: usize,
    top_queries: usize,
    admitted: (EngineAccess, CheckPlans<'_>),
) -> crate::Result<Digest> {
    let baseline = previous.comparison(&report.snapshot).allows_comparison().then(|| {
        (
            crate::ScanReference { id: None, taken_at: previous.taken_at.clone(), database: previous.identity.clone() },
            previous.findings.clone(),
        )
    });
    build(report, baseline, top, top_queries, admitted)
}

type Baseline = (crate::ScanReference, Vec<DigestFinding>);

/// Only comparisons whose exact prior scan was established by the host enter the digest.
#[derive(Default)]
struct ComparisonEvidence {
    assessed_absences: BTreeSet<usize>,
    repeated_events: BTreeMap<usize, f64>,
}

impl ComparisonEvidence {
    fn select(report: &Report, baseline: Option<&Baseline>) -> Self {
        let Some((reference, previous)) = baseline else { return Self::default() };
        let assessed_absences = previous
            .iter()
            .enumerate()
            .filter(|(_, finding)| {
                finding.actionability.is_actionable()
                    && finding.verification_basis != crate::VerificationBasis::CounterChange
                    && finding.count.is_none()
                    && !report.findings.iter().any(|current| *current.id == *finding.id)
                    && absence_assessed(report, finding)
            })
            .map(|(index, _)| index)
            .collect();
        let repeated_events = report
            .findings
            .iter()
            .filter(|current| current.is_actionable())
            .enumerate()
            .filter(|(_, current)| previous.iter().any(|finding| *finding.id == *current.id))
            .filter_map(|(index, finding)| {
                let since = event_count_since(report, finding, reference)?;
                (since > 0.0).then_some((index, since))
            })
            .collect();
        Self { assessed_absences, repeated_events }
    }
}

struct DigestInputs<'a> {
    base: &'a culprit_model::SnapshotBase,
    findings: &'a [Finding],
    headline: &'a str,
    measurement: Option<culprit_model::MeasurementContext>,
    comparison: ComparisonEvidence,
    top_queries: Vec<DigestTopQuery>,
    index_advice: DigestIndexAdvice,
    deadlocks: DigestDeadlocks,
}

fn build(
    report: &Report,
    baseline: Option<Baseline>,
    top: usize,
    top_queries: usize,
    admitted: (EngineAccess, CheckPlans<'_>),
) -> crate::Result<Digest> {
    let (engine, plans) = admitted;
    let advice = crate::analysis::index_advice_in(report, engine, plans)?;
    let active: Vec<&Finding> = report.findings.iter().filter(|f| f.is_actionable()).collect();
    let previous_at =
        baseline.as_ref().and_then(|(reference, _)| culprit_model::UtcInstant::parse(&reference.taken_at).ok());
    let paired = report.snapshot.checked_pair()?;
    let inputs = DigestInputs {
        base: paired.base(),
        findings: &report.findings,
        headline: &report.summary.headline,
        measurement: report.snapshot.identified_measurement(),
        comparison: ComparisonEvidence::select(report, baseline.as_ref()),
        top_queries: heaviest_queries(report, &active, top_queries, engine.profile()),
        index_advice: index_advice(report, advice, &active, top),
        deadlocks: deadlocks(report, previous_at.as_ref().map(culprit_model::UtcInstant::as_str), top),
    };
    Ok(compose(inputs, &active, baseline, top))
}

fn compose(inputs: DigestInputs<'_>, active: &[&Finding], baseline: Option<Baseline>, top: usize) -> Digest {
    let base = inputs.base.fields();
    let day = base.workload.as_ref().and_then(day_over_day);
    let count = |s: Severity| active.iter().filter(|f| f.severity == s).count() as u32;
    let since = baseline.map(|(reference, before)| {
        let was = |id: &str| before.iter().find(|f| f.id == id);
        DigestChanges {
            taken_at: reference.taken_at.clone(),
            new: active
                .iter()
                .filter(|f| {
                    was(&f.id).is_none_or(|before| !before.actionability.is_actionable() && event_count(f).is_none())
                })
                .take(top)
                .map(|f| item(f, None))
                .collect(),
            fixed: before
                .iter()
                .enumerate()
                .filter(|(index, _)| inputs.comparison.assessed_absences.contains(index))
                .take(top)
                .map(|(_, f)| f.clone())
                .collect(),
            // Native-qualified event increases are reported separately in `again`.
            worse: active
                .iter()
                .filter(|f| event_count(f).is_none())
                .filter_map(|f| {
                    was(&f.id)
                        .filter(|b| b.actionability.is_actionable() && f.severity > b.severity)
                        .map(|b| item(f, Some(b.severity)))
                })
                .take(top)
                .collect(),
            again: active
                .iter()
                .enumerate()
                .filter_map(|(index, f)| {
                    let since = *inputs.comparison.repeated_events.get(&index)?;
                    Some(DigestFinding { count_since: Some(since), ..item(f, None) })
                })
                .take(top)
                .collect(),
        }
    });
    Digest {
        identity: base.identity.clone(),
        measurement: inputs.measurement,
        connection: base.connection.clone(),
        server: base.server.product.clone(),
        database: base.server.database.clone(),
        environment: Some(environment_name(base.environment).to_string()),
        taken_at: base.taken_at.as_str().to_owned(),
        server_started_at: base.server.started_at.clone(),
        window: base.workload.as_ref().map(|workload| {
            t!("view.dashboard.coverage", source = workload.source_name(), window = workload.window_phrase())
        }),
        headline: inputs.headline.to_owned(),
        database_time: day.as_ref().map(day_sentence),
        day,
        counts: DigestCounts {
            active: active.len() as u32,
            high: count(Severity::High),
            medium: count(Severity::Medium),
            low: count(Severity::Low),
            stopped: inputs.findings.iter().filter(|f| f.inactive).count() as u32,
        },
        since,
        top: grouped(active, top),
        findings: inputs.findings.iter().filter(|f| !f.inactive).map(|f| item(f, None)).collect(),
        top_queries: inputs.top_queries,
        index_advice: Some(inputs.index_advice),
        deadlocks: Some(inputs.deadlocks),
    }
}

fn absence_assessed(report: &Report, finding: &DigestFinding) -> bool {
    report
        .finding_absence_problem_with_baseline(
            &finding.id,
            &finding.check,
            &finding.queries.iter().map(String::as_str).collect::<Vec<_>>(),
            finding.plan_baseline.as_ref(),
        )
        .is_none()
}

/// A statement this long is cut: enough to recognise it in a chat message, where the label says what it does.
const STATEMENT_CHARS: usize = 160;

/// `text` on one line, cut at `STATEMENT_CHARS` with an ellipsis.
fn one_line(text: &str) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= STATEMENT_CHARS {
        return flat;
    }
    let cut: String = flat.chars().take(STATEMENT_CHARS - 1).collect();
    format!("{}…", cut.trim_end())
}

/// The `n` application queries that use the most database time, as the dashboard ranks them (over Culprit's scans where
/// they measured them, those that run first), each with the findings about it.
fn heaviest_queries(report: &Report, active: &[&Finding], n: usize, profile: &Profile) -> Vec<DigestTopQuery> {
    let s = &report.snapshot;
    let Some(w) = &s.workload else { return Vec::new() };
    // Each one's share as every surface states it (over Culprit's scans where they measured it), and one whose cost is
    // behind it (stopped, or ran once) never takes the place of one that runs.
    let mut queries: Vec<_> = crate::analysis::support::app_queries_with_profile(s, profile)
        .filter(|q| q.total_time_ms > 0.0)
        .map(|q| (q, crate::analysis::query_is_history(s, q), w.statement_share(q)))
        .collect();
    queries.sort_by(|a, b| a.1.cmp(&b.1).then(b.2.total_cmp(&a.2)));
    queries
        .into_iter()
        .map(|(q, _, _)| q)
        .take(n)
        .map(|q| DigestTopQuery {
            id: q.id.clone(),
            label: crate::analysis::support::query_handle(q),
            statement: one_line(&q.text),
            tables: crate::sql::tables_in_for_grammar(&q.text, profile.grammar()),
            object: q.object_name.clone(),
            db_time_share: (w.total_time_ms > 0.0).then(|| w.statement_share(q).min(1.0)),
            total_ms: q.total_time_ms,
            runs: q.executions,
            mean_ms: w.statement_mean_ms(q),
            stopped: crate::analysis::query_stopped(s, q).is_some(),
            findings: active
                .iter()
                .filter(|f| {
                    (f.subject.kind == SubjectKind::Query && f.subject.name == q.id)
                        || f.queries.iter().any(|r| r.id == q.id)
                })
                .map(|f| f.id.to_string())
                .collect(),
        })
        .collect()
}

/// The index advisor's plan, capped at `top` per list, with Azure SQL's own recommendations after it: only those its
/// tuning check kept as findings, which it already set aside when the optimizer asks for the same index, an index
/// already serves it, or another finding already says to drop it.
fn index_advice(report: &Report, advice: crate::IndexAdvice, active: &[&Finding], top: usize) -> DigestIndexAdvice {
    let mut create: Vec<DigestIndexCreate> = advice
        .candidates
        .iter()
        .map(|c| DigestIndexCreate {
            table: format!("{}.{}", c.schema, c.table),
            keys: c.keys.clone(),
            include: c.include.clone(),
            source: crate::wire_name(&c.source),
            reason: c.reason.clone(),
            db_time_share: c.db_time_share,
            sql: c.sql.clone(),
            finding: c.finding_id.clone(),
        })
        .collect();
    let mut drop: Vec<DigestIndexDrop> = advice
        .cleanups
        .iter()
        .map(|c| DigestIndexDrop {
            kind: match c.kind {
                CleanupKind::Unused => "unused",
                CleanupKind::Duplicate => "duplicate",
                CleanupKind::Prefix => "prefix",
                CleanupKind::Overlap => "overlap",
            }
            .to_string(),
            table: format!("{}.{}", c.schema, c.table),
            index: c.index.clone(),
            keys: c.keys.clone(),
            other: c.other.clone(),
            size_bytes: c.size_bytes,
            reason: c.reason.clone(),
            sql: c.sql.clone(),
            finding: c.finding_id.clone(),
        })
        .collect();
    let kept = |id: Option<crate::FindingId>| {
        let id = id?;
        active.iter().find(|f| f.id == id)
    };
    let recommendations = report.snapshot.tuning.iter().flat_map(|t| &t.recommendations);
    for r in recommendations {
        let Some(ix) = &r.index else { continue };
        let table = format!("{}.{}", ix.schema, ix.table);
        let score = r.score.map(|s| t!("view.digest.azure_score", score = format!("{s:.0}"))).unwrap_or_default();
        if r.kind.eq_ignore_ascii_case("CreateIndex") {
            let Some(f) = kept(tuning_create_index_finding_id(&table, &ix.columns)) else {
                continue;
            };
            create.push(DigestIndexCreate {
                table,
                keys: ix.columns.clone(),
                include: ix.include.clone(),
                source: "azure".into(),
                reason: t!("view.digest.azure_create", score = &score),
                db_time_share: None,
                sql: f.fix.as_ref().and_then(|fix| fix.sql.clone()),
                finding: Some(f.id.to_string()),
            });
        } else if r.kind.eq_ignore_ascii_case("DropIndex") {
            let Some(name) = &ix.name else { continue };
            let Some(f) = kept(tuning_drop_index_finding_id(&table, name)) else { continue };
            let existing = report.snapshot.indexes.iter().find(|i| {
                i.schema.eq_ignore_ascii_case(&ix.schema)
                    && i.table.eq_ignore_ascii_case(&ix.table)
                    && i.name.eq_ignore_ascii_case(name)
            });
            drop.push(DigestIndexDrop {
                kind: "azure".into(),
                table,
                index: name.clone(),
                keys: existing.map(|i| i.key_names().into_iter().map(String::from).collect()).unwrap_or_default(),
                other: None,
                size_bytes: existing.and_then(|i| i.size_bytes),
                reason: t!("view.digest.azure_drop", score = &score),
                sql: f.fix.as_ref().and_then(|x| x.sql.clone()),
                finding: Some(f.id.to_string()),
            });
        }
    }
    let (create_total, drop_total) = (create.len() as u32, drop.len() as u32);
    create.truncate(top);
    drop.truncate(top);
    DigestIndexAdvice { create, create_total, drop, drop_total, counters: advice.counters, notes: advice.notes }
}

fn pattern_name(p: DeadlockPattern) -> &'static str {
    match p {
        DeadlockPattern::KeyLookup => "key-lookup",
        DeadlockPattern::LockConversion => "lock-conversion",
        DeadlockPattern::OppositeOrder => "opposite-order",
        DeadlockPattern::LockEscalation => "lock-escalation",
        DeadlockPattern::Parallelism => "parallelism",
        DeadlockPattern::Cycle => "cycle",
    }
}

/// The scan's deadlocks, one entry per pattern on the same tables, and how many came after `previous_at` (the
/// previous digest's scan). Without graphs to read (Postgres keeps a counter only, a permission is missing) the count
/// is `None` and the note says why, rather than reporting none.
fn deadlocks(report: &Report, previous_at: Option<&str>, top: usize) -> DigestDeadlocks {
    let s = &report.snapshot;
    let Some(d) = &s.deadlocks else {
        let why = s.source_problem(&[crate::source_id::DEADLOCKS]).or_else(|| {
            s.notes
                .iter()
                .find(|n| crate::same_source(crate::source_id::DEADLOCKS, &n.collector))
                .map(|n| n.message.to_string())
        });
        return DigestDeadlocks {
            note: Some(why.unwrap_or_else(|| t!("view.digest.deadlocks.none_exposed"))),
            ..DigestDeadlocks::default()
        };
    };
    if !d.has_database_scope() {
        return DigestDeadlocks {
            source: Some(d.source.clone()).filter(|source| !source.is_empty()),
            note: Some(
                std::iter::once(t!("evidence.deadlocks.database_scope"))
                    .chain(d.note.clone())
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            ..DigestDeadlocks::default()
        };
    }
    let unknown = d.deadlocks.is_empty() && (d.counted.is_some() || d.note.is_some());
    let at = |t: &Option<String>| t.as_deref().and_then(format::epoch_seconds);
    let after = previous_at.and_then(format::epoch_seconds);
    let mut groups: Vec<DigestDeadlockPattern> = Vec::new();
    // Database membership belongs to the original source scope, never to participant labels.
    let ours: Vec<&crate::Deadlock> = d.deadlocks.iter().collect();
    // Most recent first, so each group's first deadlock is its latest.
    for dl in &ours {
        let mut tables = dl.objects.clone();
        tables.sort();
        let name = pattern_name(dl.pattern);
        if let Some(g) = groups.iter_mut().find(|g| g.pattern == name && g.tables == tables) {
            g.count += 1;
            if at(&dl.at) > at(&g.latest_at) {
                g.latest_at = dl.at.clone();
            }
            continue;
        }
        let mut statements: Vec<String> = Vec::new();
        for p in &dl.processes {
            if let Some(text) = p.statement.as_deref().map(one_line).filter(|t| !t.is_empty())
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
        groups.push(DigestDeadlockPattern {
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
    DigestDeadlocks {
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
fn grouped(active: &[&Finding], top: usize) -> Vec<DigestFinding> {
    let key = |f: &Finding| {
        matches!(f.subject.kind, SubjectKind::Query | SubjectKind::Table | SubjectKind::Index)
            .then(|| (f.subject.kind, f.subject.name.clone()))
    };
    let mut out: Vec<(Option<(SubjectKind, String)>, DigestFinding)> = Vec::new();
    for f in active {
        let k = key(f);
        if let Some(group) = out.iter_mut().find(|(other, _)| k.is_some() && *other == k) {
            group.1.also.push(f.title.clone());
        } else if out.len() < top {
            out.push((k, item(f, None)));
        }
    }
    out.into_iter().map(|(_, item)| item).collect()
}

const DAY: f64 = 24.0 * 3600.0;
/// The history starts on a bucket boundary, so a "2-day" window can begin a little after two days ago.
const SLACK: f64 = 1800.0;

/// Database time in the last 24 hours and the 24 hours before, from the timeline. Buckets that straddle a cut count in
/// proportion. `None` without a timeline or under a day of it; no day before when the history is shorter than two.
fn day_over_day<P, C, V, W, T>(w: &culprit_model::workload::Workload<P, C, V, W, T>) -> Option<DigestDay> {
    let t = w.timeline.as_ref()?;
    let end = format::epoch_seconds(culprit_model::UtcInstant::parse(&t.end).ok()?.as_str())?;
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
    Some(DigestDay {
        last_ms: within(end - DAY, end)?,
        before_ms: (covered >= 2.0 * DAY - SLACK).then(|| within(end - 2.0 * DAY, end - DAY)).flatten(),
    })
}

/// "Database time: 2.1 h in the last 24 hours, up 35% from the 24 hours before (1.6 h)."
fn day_sentence(d: &DigestDay) -> String {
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
fn environment_name(environment: Environment) -> &'static str {
    match environment {
        Environment::Production => "production",
        Environment::Staging => "staging",
        Environment::Development => "development",
        Environment::Local => "local",
    }
}

/// The original retained total, independent of whether its native population can be compared across captures.
fn event_count(f: &Finding) -> Option<f64> {
    let metric = match f.facts.refine_role {
        Some(crate::FindingRole::LockEscalations) => crate::analysis::signals::ESCALATIONS_METRIC,
        _ => return None,
    };
    f.metrics.iter().find(|m| m.is(metric)).map(|m| m.value)
}

/// Reuse the native per-index comparison only for the exact prior scan selected by this digest. A digest has no
/// native counter proof or scan id, and cannot replace that authority with its table total or server uptime.
fn event_count_since(report: &Report, finding: &Finding, previous: &crate::ScanReference) -> Option<f64> {
    if finding.facts.refine_role != Some(crate::FindingRole::LockEscalations)
        || previous.id.is_none()
        || previous.database.is_none()
    {
        return None;
    }
    let baseline = report.snapshot.escalations_before.as_ref()?;
    if baseline.reference.as_ref()? != previous {
        return None;
    }
    let tables = report
        .snapshot
        .indexes
        .iter()
        .filter(|index| format!("{}.{}", index.schema, index.table) == finding.subject.name)
        .map(|index| (index.schema.as_str(), index.table.as_str()))
        .collect::<std::collections::BTreeSet<_>>();
    if tables.len() != 1 {
        return None;
    }
    let (schema, table) = tables.first()?;
    baseline.since(&report.snapshot, schema, table)
}

fn item(f: &Finding, was: Option<Severity>) -> DigestFinding {
    DigestFinding {
        plan_baseline: f.facts.plan_baseline.clone(),
        check: f.check.to_string(),
        queries: f.queries.iter().map(|q| q.id.clone()).collect(),
        id: f.id.to_string(),
        title: f.title.clone(),
        severity: f.severity,
        actionability: f.actionability,
        verification_basis: f.verification_basis,
        db_time_share: f.impact.db_time_share,
        impact: f.impact.label.clone(),
        was,
        also: Vec::new(),
        detail: None,
        count: event_count(f),
        count_since: None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BTreeMap, BTreeSet, Baseline, CheckPlans, CleanupKind, ComparisonEvidence, DAY, DeadlockPattern, Digest,
        DigestChanges, DigestCounts, DigestDay, DigestDeadlockPattern, DigestDeadlocks, DigestFinding,
        DigestIndexAdvice, DigestIndexCreate, DigestIndexDrop, DigestInputs, DigestTopQuery, EngineAccess, Environment,
        Finding, Profile, Report, SLACK, STATEMENT_CHARS, Severity, SubjectKind, absence_assessed, build, compose,
        day_over_day, day_sentence, deadlocks, digest_in, digest_since_in, digest_since_with, digest_with,
        environment_name, event_count, event_count_since, format, grouped, heaviest_queries, index_advice, item,
        one_line, pattern_name, t,
    };

    fn report() -> Report {
        let text = std::fs::read_to_string(format!("{}/../../fixtures/mssql-demo.json", env!("CARGO_MANIFEST_DIR")))
            .expect("fixture");
        {
            let snapshot: crate::SnapshotDraft = serde_json::from_str(&text).expect("snapshot");
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
    }

    #[test]
    fn an_unknown_bucket_is_not_a_measured_zero_in_the_daily_digest() {
        let report = report();
        let mut workload =
            report.snapshot.checked_pair().unwrap().base().fields().workload.clone().expect("workload fixture");
        workload.window_start = Some("2026-01-01T00:00:00Z".into());
        workload.timeline = Some(culprit_model::workload::Timeline {
            starts: vec!["2026-01-01T00:00:00Z".into()],
            end: "2026-01-02T00:00:00Z".into(),
            time_ms: vec![Some(0.0)],
            executions: vec![Some(0.0)],
            ..Default::default()
        });
        assert_eq!(day_over_day(&workload).unwrap().last_ms, 0.0);
        workload.timeline.as_mut().unwrap().time_ms[0] = None;
        assert!(day_over_day(&workload).is_none());
    }

    #[test]
    fn a_first_digest_counts_and_ranks_without_changes() {
        let r = report();
        let d = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                None,
                3,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        let active = r.findings.iter().filter(|f| f.is_actionable()).count() as u32;
        assert_eq!(d.counts.active, active);
        assert_eq!(d.counts.high + d.counts.medium + d.counts.low, active);
        assert_eq!(d.top.len(), 3.min(active as usize));
        assert_eq!(d.top[0].id, r.findings.iter().find(|f| f.is_actionable()).unwrap().id.as_str());
        assert!(d.since.is_none());
        assert_eq!(d.headline, r.summary.headline);
        // The demo's history covers under a day: no day-over-day comparison.
        assert!(d.database_time.is_none() && d.day.is_none());
    }

    /// `hours` hourly buckets ending at 2026-10-12T12:00Z, the bucket `i` hours before the end holding `ms(i)`.
    fn hourly(hours: usize, ms: impl Fn(usize) -> f64) -> crate::Workload {
        let at = |h: usize| format!("2026-10-{:02}T{:02}:00:00Z", 10 + h / 24, h % 24);
        let first = 60 - hours;
        let mut w = report().snapshot.workload.expect("workload");
        w.window_start = Some(at(first));
        w.timeline = Some(crate::Timeline {
            source: Default::default(),
            starts: (first..60).map(at).collect(),
            end: at(60),
            time_ms: (first..60).map(|h| Some(ms(60 - h))).collect(),
            executions: vec![Some(0.0); hours],
            unknown: None,
        });
        w
    }

    #[test]
    fn database_time_compares_the_last_24_hours_with_the_24_before() {
        // 49 hours of history: 200 ms an hour in the last day, 100 in the day before, an hour older than that.
        let w = hourly(49, |ago| if ago <= 24 { 200.0 } else { 100.0 });
        let day = day_over_day(&w).expect("a day");
        assert_eq!(day, DigestDay { last_ms: 4_800.0, before_ms: Some(2_400.0) });
        assert_eq!(
            day_sentence(&day),
            "Database time: 4.8 s in the last 24 hours, up 2.0× from the 24 hours before (2.4 s)."
        );
        // A bucket that straddles a cut counts in proportion: the window starts half way into the first bucket.
        let mut w = hourly(48, |_| 100.0);
        if let Some(t) = w.timeline.as_mut() {
            t.starts[0] = "2026-10-10T11:30:00Z".into();
        }
        let day = day_over_day(&w).expect("a day");
        assert_eq!(day.last_ms, 2_400.0);
        assert!((day.before_ms.expect("day before") - 2_400.0).abs() < 1e-6);
    }

    #[test]
    fn a_day_holding_a_lower_bound_is_not_compared() {
        // The bucket 30 hours ago holds only a lower bound (a running total fell without a reset): the day before has
        // no total to compare; one 3 hours ago leaves the last day without one either.
        let mut w = hourly(49, |_| 100.0);
        let mark = |w: &mut crate::Workload, ago: usize| {
            let t = w.timeline.as_mut().unwrap();
            let mut unknown = t.unknown.clone().unwrap_or_else(|| vec![false; t.starts.len()]);
            let at = t.starts.len() - ago;
            unknown[at] = true;
            t.unknown = Some(unknown);
        };
        mark(&mut w, 30);
        let day = day_over_day(&w).expect("the last day is whole");
        assert_eq!(day.before_ms, None);
        mark(&mut w, 3);
        assert_eq!(day_over_day(&w), None);
    }

    #[test]
    fn database_time_without_two_days_of_history() {
        let day = day_over_day(&hourly(30, |_| 100.0)).expect("a day");
        assert_eq!(day.before_ms, None);
        assert_eq!(day_sentence(&day), "Database time: 2.4 s in the last 24 hours.");
        assert_eq!(day_over_day(&hourly(10, |_| 100.0)), None);
    }

    #[test]
    fn database_time_says_how_much_it_moved() {
        let say = |last_ms, before_ms| day_sentence(&DigestDay { last_ms, before_ms: Some(before_ms) });
        assert!(
            say(13_500.0, 10_000.0).contains("up 35% from the 24 hours before (10.0 s)"),
            "{}",
            say(13_500.0, 10_000.0)
        );
        assert!(say(6_000.0, 10_000.0).contains("down 40% from"), "{}", say(6_000.0, 10_000.0));
        assert!(say(10_400.0, 10_000.0).contains("about the same as the 24 hours before"));
    }

    #[test]
    fn findings_about_the_same_query_are_one_item() {
        let mut r = report();
        let active: Vec<usize> = (0..r.findings.len()).filter(|&i| !r.findings[i].inactive).collect();
        let (a, b) = (active[0], active[2]);
        for i in [a, b] {
            r.findings[i].subject = crate::Subject { kind: SubjectKind::Query, name: "42".into() };
        }
        let d = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                None,
                3,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(d.top.len(), 3);
        assert_eq!(d.top[0].id, r.findings[a].id.as_str());
        assert_eq!(d.top[0].also, [r.findings[b].title.clone()]);
        assert!(d.top.iter().all(|f| *f.id != *r.findings[b].id));
        // Every finding is still kept for the next comparison.
        assert!(d.findings.iter().any(|f| *f.id == *r.findings[b].id));
    }

    #[test]
    fn a_previous_digest_is_as_good_a_baseline_as_its_report() {
        let now = report();
        let mut before = now.clone();
        before.snapshot.taken_at = "2026-10-10T06:00:00Z".into();
        let gone = before.findings.remove(0);
        let from_report = {
            let report: &crate::Report = &now;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                Some(&before),
                10,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .since
        .expect("changes");
        let previous = {
            let report: &crate::Report = &before;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                None,
                3,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(previous.findings.len(), before.findings.iter().filter(|f| f.is_actionable()).count());
        let from_digest = {
            let report: &crate::Report = &now;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_since_in(
                report,
                &previous,
                10,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .since
        .expect("changes");
        assert_eq!(from_digest, from_report);
        assert_eq!(from_digest.new[0].id, gone.id.as_str());
    }

    fn with_escalations(mut r: Report, count: f64) -> Report {
        let mut f = crate::analysis::support::finding(
            "lock-escalations",
            "dbo.orders",
            crate::Category::Indexes,
            crate::analysis::support::subject(SubjectKind::Table, "dbo.orders"),
        );
        f.facts.refine_role = Some(crate::FindingRole::LockEscalations);
        f.title = "Row locks on orders escalated to a lock on the whole table".into();
        f.metrics = vec![crate::Metric::said(crate::analysis::signals::ESCALATIONS_METRIC, count, crate::Unit::Count)];
        r.findings.push(f);
        r
    }

    #[test]
    fn raw_escalation_totals_do_not_prove_growth_reset_or_a_quiet_interval() {
        let again = |now: f64, before: f64| {
            let mut previous = with_escalations(report(), before);
            previous.snapshot.taken_at = "2026-10-10T06:00:00Z".into();
            let d = {
                let report: &crate::Report = &with_escalations(report(), now);
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                crate::analysis::digest_in(
                    report,
                    Some(&previous),
                    10,
                    5,
                    crate::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            };
            assert_eq!(d.findings.iter().find(|f| f.id == "lock-escalations:dbo.orders").unwrap().count, Some(now));
            // A previous digest carries the count too.
            let from_digest = {
                let report: &crate::Report = &with_escalations(report(), now);
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                crate::analysis::digest_since_in(
                    report,
                    &{
                        let report: &crate::Report = &previous;
                        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(
                            &report.snapshot.server.engine,
                        ))
                        .unwrap();
                        let owner = roster.require(&report.snapshot.server.engine).unwrap();
                        crate::analysis::digest_in(
                            report,
                            None,
                            10,
                            5,
                            crate::EngineAccess::admitted(owner),
                            crate::CheckEngines::Admitted(&roster).plans(),
                        )
                        .unwrap()
                    },
                    10,
                    5,
                    crate::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            };
            assert_eq!(from_digest.since, d.since);
            d.since.expect("changes").again.iter().map(|f| f.count_since).collect::<Vec<_>>()
        };
        assert!(again(7.0, 4.0).is_empty());
        assert!(again(7.0, 7.0).is_empty());
        // Shrinking counts do not establish a native reset or make the smaller total recent.
        assert!(again(2.0, 10.0).is_empty());
        // A finding without a count since startup never shows here.
        assert!(
            {
                let current: &crate::Report = &report();
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&current.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&current.snapshot.server.engine).unwrap();
                crate::analysis::digest_in(
                    current,
                    Some(&report()),
                    10,
                    5,
                    crate::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .since
            .expect("changes")
            .again
            .is_empty()
        );
    }

    fn with_native_escalations(mut report: Report, count: f64) -> Report {
        use crate::telemetry::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
        let mut index = report.snapshot.indexes[0].clone();
        index.schema = "dbo".into();
        index.table = "orders".into();
        index.contention = Some(crate::IndexContention {
            source_owner: Some(SharedResourceIdentity {
                engine: crate::engine_ids::MSSQL,
                kind: SharedResourceKind::Node,
                namespace: NativeIdentity::new("controlled-native-cluster"),
                native: NativeIdentity::new("controlled-native-member"),
            }),
            reset: crate::ResetMarker::Generation("controlled-native-index-generation".into()),
            lock_escalations: count,
            ..Default::default()
        });
        report.snapshot.indexes = vec![index];
        with_escalations(report, count)
    }

    // Native identities and metrics establish the comparison independently of localized wording.
    #[test]
    fn native_event_deltas_require_the_exact_selected_parent_and_survive_localized_metrics() {
        let english_label = crate::i18n::scope("en", || {
            with_native_escalations(report(), 4.0).findings.last().unwrap().metrics[0].label.clone()
        });
        let mut previous = crate::i18n::scope("fr", || with_native_escalations(report(), 4.0));
        assert_ne!(previous.findings.last().unwrap().metrics[0].label, english_label);
        previous.snapshot.taken_at = "2026-10-10T06:00:00Z".into();
        let mut current = with_native_escalations(report(), 7.0);
        current.snapshot.escalations_before =
            crate::EscalationBaseline::from_scan(&previous.snapshot, &current.snapshot);
        let d = {
            let report: &crate::Report = &current;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                Some(&previous),
                10,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(d.since.expect("changes").again.iter().map(|f| f.count_since).collect::<Vec<_>>(), [Some(3.0)]);
        // A digest retains the total, but not the native points/scan identity. It cannot borrow this saved baseline.
        let prior_digest = {
            let report: &crate::Report = &previous;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                None,
                10,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert!(
            {
                let report: &crate::Report = &current;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                crate::analysis::digest_since_in(
                    report,
                    &prior_digest,
                    10,
                    5,
                    crate::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .since
            .unwrap()
            .again
            .is_empty()
        );
        let mut another_parent = previous.clone();
        another_parent.snapshot.id = "another-scan-at-the-same-clock".into();
        assert!(
            {
                let report: &crate::Report = &current;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                crate::analysis::digest_in(
                    report,
                    Some(&another_parent),
                    10,
                    5,
                    crate::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .since
            .unwrap()
            .again
            .is_empty()
        );
        current.snapshot.indexes[0].contention.as_mut().unwrap().source_owner = None;
        assert!(
            {
                let report: &crate::Report = &current;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                crate::analysis::digest_in(
                    report,
                    Some(&previous),
                    10,
                    5,
                    crate::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .since
            .unwrap()
            .again
            .is_empty()
        );
    }

    #[test]
    fn a_digest_lists_the_heaviest_queries_first() {
        let r = report();
        let d = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                None,
                3,
                2,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(d.top_queries.len(), 2);
        assert!(d.top_queries[0].total_ms >= d.top_queries[1].total_ms);
        let heaviest = {
            let snapshot: &crate::SnapshotDraft = &r.snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::app_queries_in(snapshot, crate::EngineAccess::admitted(owner))
        }
        .max_by(|a, b| a.total_time_ms.total_cmp(&b.total_time_ms))
        .expect("a query");
        let first = &d.top_queries[0];
        assert_eq!(first.id, heaviest.id);
        assert_eq!(first.label, crate::analysis::support::query_handle(heaviest));
        assert!(first.db_time_share.is_some_and(|s| s > 0.0 && s <= 1.0));
        assert!(!first.statement.contains('\n') && first.statement.chars().count() <= STATEMENT_CHARS);
        // Every finding about it, by subject or by the queries it names.
        let about: Vec<&str> = r
            .findings
            .iter()
            .filter(|f| f.is_actionable())
            .filter(|f| {
                (f.subject.kind == SubjectKind::Query && f.subject.name == first.id)
                    || f.queries.iter().any(|q| q.id == first.id)
            })
            .map(|f| f.id.as_str())
            .collect();
        assert_eq!(first.findings, about);
        // `--top-queries 0` leaves them out.
        assert!(
            {
                let report: &crate::Report = &r;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                crate::analysis::digest_in(
                    report,
                    None,
                    3,
                    0,
                    crate::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .top_queries
            .is_empty()
        );
    }

    #[test]
    fn index_advice_is_capped_but_counts_everything() {
        let r = report();
        let full = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::index_advice_in(
                report,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        let d = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                None,
                1,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .index_advice
        .expect("advice");
        assert_eq!(d.create_total as usize, full.candidates.len());
        assert_eq!(d.drop_total as usize, full.cleanups.len());
        assert!(full.candidates.len() > 1 && full.cleanups.len() > 1, "the demo needs more than one of each");
        assert_eq!((d.create.len(), d.drop.len()), (1, 1));
        assert_eq!(d.create[0].table, format!("{}.{}", full.candidates[0].schema, full.candidates[0].table));
        assert_eq!(d.create[0].sql, full.candidates[0].sql);
        assert_eq!(d.drop[0].index, full.cleanups[0].index);
    }

    #[test]
    fn azure_index_recommendations_join_the_advice() {
        let mut s = report().snapshot;
        s.tuning = Some(crate::TuningAdvice {
            recommendations: vec![crate::TuningRecommendation {
                name: "IR_1".into(),
                kind: "CreateIndex".into(),
                state: Some("Active".into()),
                score: Some(64.0),
                script: Some("CREATE NONCLUSTERED INDEX [nci_1] ON [shop].[orders] ([channel], [created_at])".into()),
                index: Some(crate::RecommendedIndex {
                    schema: "shop".into(),
                    table: "orders".into(),
                    name: Some("nci_1".into()),
                    columns: vec!["channel".into(), "created_at".into()],
                    include: vec!["total".into()],
                }),
                ..Default::default()
            }],
            ..Default::default()
        });
        let w = s.workload.as_mut().unwrap();
        let q = &mut w.queries[0];
        q.text = "SELECT total FROM shop.orders WHERE channel = 1 AND created_at = @date".into();
        q.plan = None;
        q.executions = 1000.0;
        q.total_time_ms = 100_000.0;
        q.mean_time_ms = 100.0;
        q.first_seen = None;
        q.last_seen = None;
        let mut report = {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let d = {
            let report: &crate::Report = &report;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                None,
                10,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .index_advice
        .expect("advice");
        let azure = d.create.iter().find(|c| c.source == "azure").expect("Azure's recommendation");
        assert_eq!(azure.table, "shop.orders");
        assert_eq!(azure.keys, ["channel", "created_at"]);
        assert!(azure.reason.contains("64 out of 100"), "{}", azure.reason);
        assert!(azure.sql.as_deref().is_some_and(|q| q.starts_with("CREATE NONCLUSTERED INDEX [nci_1]")));
        assert_eq!(azure.finding.as_deref(), Some("tuning-advice:create-index:shop.orders(channel,created_at)"));
        // A caller may withhold executable advice after analysis, for example for archived schema evidence. The
        // digest must honor that final permission even while the original native script remains inspectable.
        let finding =
            report.findings.iter_mut().find(|finding| Some(finding.id.as_str()) == azure.finding.as_deref()).unwrap();
        finding.fix.as_mut().unwrap().sql = None;
        assert!(report.snapshot.tuning.as_ref().unwrap().recommendations[0].script.is_some());
        let reduced = {
            let report: &crate::Report = &report;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                None,
                10,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .index_advice
        .unwrap();
        let native = reduced.create.iter().find(|entry| entry.source == "azure").unwrap();
        assert!(native.sql.is_none(), "raw native scripts cannot restore withheld executable advice");
    }

    fn deadlock(at: &str, pattern: &str, objects: &[&str]) -> crate::Deadlock {
        serde_json::from_value(serde_json::json!({
            "id": format!("dl-{at}"), "at": at, "source": "system_health", "pattern": pattern, "objects": objects,
            "processes": [
                {"id": "p1", "victim": true, "statement": "UPDATE shop.orders SET total = ? WHERE id = ?", "wait_mode": "U"},
                {"id": "p2", "victim": false, "statement": "SELECT  total\n FROM shop.orders WHERE id = ?", "wait_mode": "S"},
            ],
            "resources": [], "headline": "Two sessions waited on each other.", "explanation": "",
            "fixes": [{"title": "Touch rows in the same order", "detail": ""}],
        }))
        .expect("deadlock")
    }

    fn with_deadlocks(deadlocks: Vec<crate::Deadlock>) -> Report {
        let mut r = report();
        r.snapshot.deadlocks = Some(crate::DeadlockReport {
            scope: Some(crate::MeasurementScope::Database),
            deadlocks,
            source: "system_health".into(),
            since_hours: 48.0,
            ..Default::default()
        });
        r
    }

    #[test]
    fn deadlocks_are_grouped_by_pattern_and_counted_since_the_previous_digest() {
        let r = with_deadlocks(vec![
            deadlock("2026-10-11T11:00:00Z", "opposite-order", &["shop.orders", "shop.customers"]),
            deadlock("2026-10-11T09:00:00Z", "opposite-order", &["shop.customers", "shop.orders"]),
            deadlock("2026-10-10T20:00:00Z", "key-lookup", &["shop.customers"]),
        ]);
        let d = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                None,
                5,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .deadlocks
        .expect("deadlocks");
        assert_eq!((d.count, d.since_hours, d.new_since), (Some(3), Some(48.0), None));
        assert_eq!(d.latest_at.as_deref(), Some("2026-10-11T11:00:00Z"));
        assert_eq!(d.patterns.len(), 2);
        let first = &d.patterns[0];
        assert_eq!((first.pattern.as_str(), first.count), ("opposite-order", 2));
        assert_eq!(first.tables, ["shop.customers", "shop.orders"]);
        assert_eq!(first.latest_at.as_deref(), Some("2026-10-11T11:00:00Z"));
        assert_eq!(
            first.statements,
            ["UPDATE shop.orders SET total = ? WHERE id = ?", "SELECT total FROM shop.orders WHERE id = ?"]
        );
        assert_eq!(first.lock_modes, ["U", "S"]);
        assert_eq!(first.fix.as_deref(), Some("Touch rows in the same order"));
        // Compared with a previous digest taken at 10:00: one came after it.
        let mut previous = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                None,
                5,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        previous.taken_at = "2026-10-11T10:00:00Z".into();
        assert_eq!(
            {
                let report: &crate::Report = &r;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                crate::analysis::digest_since_in(
                    report,
                    &previous,
                    5,
                    5,
                    crate::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .deadlocks
            .expect("deadlocks")
            .new_since,
            Some(1)
        );
        // Capped like the findings.
        assert_eq!(
            {
                let report: &crate::Report = &r;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                crate::analysis::digest_in(
                    report,
                    None,
                    1,
                    5,
                    crate::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .deadlocks
            .expect("deadlocks")
            .patterns
            .len(),
            1
        );
    }

    #[test]
    fn deadlocks_that_cant_be_read_are_not_reported_as_none() {
        // No deadlocks collected: the collector's note says why.
        let mut r = report();
        r.snapshot.deadlocks = None;
        r.snapshot.notes.push(crate::CollectorNote {
            collector: "deadlocks".into(),
            message: crate::LocalizedText::raw("Reading deadlocks needs VIEW SERVER STATE."),
            table: None,
        });
        let d = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                None,
                5,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .deadlocks
        .expect("deadlocks");
        assert_eq!((d.count, d.note.as_deref()), (None, Some("Reading deadlocks needs VIEW SERVER STATE.")));
        // A counter without graphs (Postgres): counted, but no count of graphs.
        let mut r = with_deadlocks(Vec::new());
        if let Some(d) = r.snapshot.deadlocks.as_mut() {
            d.counted = Some(3.0);
            d.note = Some("Postgres counts deadlocks; their details are in the server log.".into());
        }
        let d = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                None,
                5,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .deadlocks
        .expect("deadlocks");
        assert_eq!((d.count, d.counted), (None, Some(3.0)));
        assert!(d.note.is_some());
        // Read, and none: zero.
        assert_eq!(
            {
                let report: &crate::Report = &with_deadlocks(Vec::new());
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                crate::analysis::digest_in(
                    report,
                    None,
                    5,
                    5,
                    crate::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .deadlocks
            .expect("deadlocks")
            .count,
            Some(0)
        );
    }

    #[test]
    fn a_digest_reports_what_is_new_fixed_and_worse_since_the_previous_one() {
        let mut now = report();
        let mut before = now.clone();
        before.snapshot.taken_at = "2026-10-10T06:00:00Z".into();
        let gone = before.findings.remove(0);
        let mut old = now.findings[1].clone();
        old.id = culprit_model::FindingId::parse("unused-index:shop.old_table").expect("valid fixture identifier");
        before.findings.push(old.clone());
        let assessed = now.assessments.iter_mut().find(|a| a.check == "unused-index").unwrap();
        assessed.status = crate::CheckStatus::Assessed;
        assessed.reason = None;
        // A finding that is medium or high now was low before.
        let rising = before.findings.iter().position(|f| f.is_actionable() && f.severity > Severity::Low).expect("one");
        before.findings[rising].severity = Severity::Low;
        let rising = before.findings[rising].id.to_string();

        let changes = {
            let report: &crate::Report = &now;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                Some(&before),
                10,
                5,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .since
        .expect("changes");
        assert_eq!(changes.taken_at, "2026-10-10T06:00:00Z");
        assert_eq!(changes.new.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), [gone.id.as_str()]);
        assert_eq!(changes.fixed.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), [old.id.as_str()]);
        assert_eq!(changes.worse.len(), 1);
        assert_eq!(changes.worse[0].id, rising);
        assert_eq!(changes.worse[0].was, Some(Severity::Low));
    }

    #[test]
    fn saved_digests_compare_by_the_check_they_recorded_even_when_ids_share_its_colons() {
        let mut before = report();
        before.findings.truncate(1);
        let f = &mut before.findings[0];
        f.id = culprit_model::FindingId::parse("team:policy:one").expect("valid fixture identifier");
        f.check = culprit_model::CheckId::parse("team:policy").expect("valid fixture identifier");
        f.verification_basis = crate::VerificationBasis::Rescan;
        let previous = {
            let report: &crate::Report = &before;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::digest_in(
                report,
                None,
                100,
                0,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(previous.findings[0].check, "team:policy");
        let mut after = before.clone();
        after.findings.clear();
        after.assessments = vec![
            crate::CheckAssessment {
                check: "team".into(),
                title: String::new(),
                status: crate::CheckStatus::Assessed,
                reason: None,
                assessed_queries: Vec::new(),
            },
            crate::CheckAssessment {
                check: "team:policy".into(),
                title: String::new(),
                status: crate::CheckStatus::Unavailable,
                reason: Some("The policy source was unavailable.".into()),
                assessed_queries: Vec::new(),
            },
        ];
        assert!(
            {
                let report: &crate::Report = &after;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                crate::analysis::digest_since_in(
                    report,
                    &previous,
                    100,
                    0,
                    crate::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .since
            .unwrap()
            .fixed
            .is_empty()
        );
        after.assessments[1].status = crate::CheckStatus::Assessed;
        after.assessments[1].reason = None;
        assert_eq!(
            {
                let report: &crate::Report = &after;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                crate::analysis::digest_since_in(
                    report,
                    &previous,
                    100,
                    0,
                    crate::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .since
            .unwrap()
            .fixed
            .len(),
            1
        );
    }
}

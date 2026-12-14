//! Portable scan digest assembly: counts, finding deltas, day-over-day workload comparisons,
//! heaviest queries, index advice capping, and deadlock pattern grouping.

use std::collections::BTreeMap;

use crate::workload_evidence::{RecordedStatements, same_display_key};
use culprit_check_kit::{
    engine_policy::AnalysisPolicies, evidence::query_stopped, statement_handle::indexed_app_queries,
};
use culprit_model::reports::advice::IndexAdvice;
use culprit_model::reports::digest::{
    Digest, DigestChanges, DigestCounts, DigestDay, DigestDeadlockPattern, DigestDeadlocks, DigestFinding,
    DigestIndexAdvice, DigestIndexCreate, DigestIndexDrop, DigestTopQuery, PlanBaseline,
};
use culprit_model::{
    Environment, Severity, SnapshotBase, UtcInstant,
    deadlock::{Deadlock, DeadlockPattern, DeadlockReport},
    dialect::GrammarProfile,
    finding::{Finding, SubjectKind, VerificationBasis},
    format,
    identity::ScanReference,
    sql, t,
    time::MeasurementContext,
    workload::Workload,
};

/// A statement this long is cut: enough to recognise it in a chat message, where the label says what it does.
pub const STATEMENT_CHARS: usize = 160;

const DAY: f64 = 24.0 * 3600.0;
/// The history starts on a bucket boundary, so a "2-day" window can begin a little after two days ago.
const SLACK: f64 = 1800.0;

/// Compare and group using the original evidence. Only the projected words can enter the digest.
pub struct DigestFindingInput<'a, Facts> {
    pub evidence: &'a Finding<Facts>,
    pub display_title: &'a str,
    pub display_impact: &'a str,
    pub event_count: Option<f64>,
    pub plan_baseline: Option<&'a PlanBaseline>,
}

/// A display finding may explain a change, but a counter increase also needs the
/// exact original finding from the selected scan. Repeated IDs cannot select one.
pub struct DigestBaseline<'a, Facts> {
    reference: ScanReference,
    findings: Vec<DigestFinding>,
    originals: BTreeMap<&'a str, Option<&'a Finding<Facts>>>,
}

fn record_original<'a, Facts>(
    originals: &mut BTreeMap<&'a str, Option<&'a Finding<Facts>>>,
    finding: &'a Finding<Facts>,
) {
    originals.entry(finding.id.as_str()).and_modify(|previous| *previous = None).or_insert(Some(finding));
}

impl<'a, Facts> DigestBaseline<'a, Facts> {
    pub fn from_scan(reference: ScanReference, findings: impl Iterator<Item = DigestFindingInput<'a, Facts>>) -> Self {
        let mut originals = BTreeMap::new();
        let findings = findings
            .filter(|input| !input.evidence.inactive)
            .map(|input| {
                record_original(&mut originals, input.evidence);
                finding_item(&input, None)
            })
            .collect();
        Self { reference, findings, originals }
    }

    /// Imported digests have no private scan ID. Never reuse their display details for a later scan.
    pub fn published(previous: &Digest) -> Self {
        let reference =
            ScanReference { id: None, taken_at: previous.taken_at.clone(), database: previous.identity.clone() };
        Self::import(reference, previous.findings.clone())
    }

    fn import(reference: ScanReference, mut findings: Vec<DigestFinding>) -> Self {
        for finding in &mut findings {
            finding.detail = None;
        }
        Self { reference, findings, originals: BTreeMap::new() }
    }

    pub fn observed_at(&self) -> Option<UtcInstant> {
        UtcInstant::parse(&self.reference.taken_at).ok()
    }

    fn changes(
        &self,
        current: &[DigestFindingInput<'_, Facts>],
        active: &[&DigestFindingInput<'_, Facts>],
        top: usize,
        absence_assessed: impl Fn(&DigestFinding) -> bool,
        event_increase: impl Fn(&Finding<Facts>, &Finding<Facts>, &ScanReference) -> Option<f64>,
    ) -> DigestChanges {
        let mut previous = BTreeMap::new();
        for finding in &self.findings {
            previous.entry(finding.id.as_str()).or_insert(finding);
        }
        // A stopped or informational finding is still present in the new scan.
        let mut present = BTreeMap::new();
        for input in current {
            record_original(&mut present, input.evidence);
        }
        DigestChanges {
            taken_at: self.reference.taken_at.clone(),
            new: active
                .iter()
                .filter(|input| {
                    previous
                        .get(input.evidence.id.as_str())
                        .is_none_or(|prior| !prior.actionability.is_actionable() && input.event_count.is_none())
                })
                .take(top)
                .map(|input| finding_item(input, None))
                .collect(),
            fixed: self
                .findings
                .iter()
                .filter(|prior| {
                    prior.actionability.is_actionable()
                        && prior.verification_basis != VerificationBasis::CounterChange
                        && prior.count.is_none()
                        && !present.contains_key(prior.id.as_str())
                        && absence_assessed(prior)
                })
                .take(top)
                .cloned()
                .collect(),
            worse: active
                .iter()
                .filter(|input| input.event_count.is_none())
                .filter_map(|input| {
                    let prior = previous.get(input.evidence.id.as_str())?;
                    (prior.actionability.is_actionable() && input.evidence.severity > prior.severity)
                        .then(|| finding_item(input, Some(prior.severity)))
                })
                .take(top)
                .collect(),
            again: active
                .iter()
                .filter_map(|input| {
                    let id = input.evidence.id.as_str();
                    let now = (*present.get(id)?)?;
                    let prior = (*self.originals.get(id)?)?;
                    let since = event_increase(now, prior, &self.reference)?;
                    (since > 0.0).then(|| DigestFinding { count_since: Some(since), ..finding_item(input, None) })
                })
                .take(top)
                .collect(),
        }
    }
}

pub struct DigestComposeInput<'a, Facts> {
    pub base: &'a SnapshotBase,
    pub findings: &'a [DigestFindingInput<'a, Facts>],
    pub headline: &'a str,
    pub measurement: Option<MeasurementContext>,
    pub baseline: Option<DigestBaseline<'a, Facts>>,
    pub top_queries: Vec<DigestTopQuery>,
    pub index_advice: DigestIndexAdvice,
    pub deadlocks: DigestDeadlocks,
    pub top: usize,
}

/// Ranking and rates come from the original observations. Only the paired
/// display workload may provide statement text, object names and labels.
pub struct DigestWorkload<'a, P, C, V, W> {
    pub observed: Option<&'a Workload<P, C, V, W>>,
    pub sources: &'a [culprit_model::SourceOutcome],
    pub display: Option<&'a Workload<P, C, V, W>>,
    pub engine: culprit_model::Engine,
    pub policies: &'a AnalysisPolicies,
}

struct Candidate<'a, Query> {
    observed: &'a Query,
    display: &'a Query,
    is_history: bool,
    statement_share: f64,
}

pub fn compose<Facts>(
    input: DigestComposeInput<'_, Facts>,
    absence_assessed: impl Fn(&DigestFinding) -> bool,
    event_increase: impl Fn(&Finding<Facts>, &Finding<Facts>, &ScanReference) -> Option<f64>,
) -> Digest {
    let base = input.base.fields();
    let day = base.workload.as_ref().and_then(day_over_day);
    let active: Vec<_> = input.findings.iter().filter(|input| input.evidence.is_actionable()).collect();
    let count = |s: Severity| active.iter().filter(|input| input.evidence.severity == s).count() as u32;
    let since = input
        .baseline
        .map(|baseline| baseline.changes(input.findings, &active, input.top, absence_assessed, event_increase));
    Digest {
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
        counts: DigestCounts {
            active: active.len() as u32,
            high: count(Severity::High),
            medium: count(Severity::Medium),
            low: count(Severity::Low),
            stopped: input.findings.iter().filter(|f| f.evidence.inactive).count() as u32,
        },
        since,
        top: grouped(&active, input.top),
        findings: input.findings.iter().filter(|f| !f.evidence.inactive).map(|f| finding_item(f, None)).collect(),
        top_queries: input.top_queries,
        index_advice: Some(input.index_advice),
        deadlocks: Some(input.deadlocks),
    }
}

/// Keep complete SQL tokens from this digest's already projected workload.
pub fn one_line(text: &str, grammar: &GrammarProfile) -> String {
    sql::scanner::one_line_template(text, grammar, STATEMENT_CHARS)
}

impl<P, C, V, W> DigestWorkload<'_, P, C, V, W> {
    pub fn heaviest<Facts>(
        &self,
        findings: &[DigestFindingInput<'_, Facts>],
        n: usize,
    ) -> culprit_model::Result<Vec<DigestTopQuery>> {
        let (source, display) = match (self.observed, self.display) {
            (Some(source), Some(display)) => (source, display),
            (None, None) => return Ok(Vec::new()),
            _ => return Err(culprit_model::EngineRefusal::InvalidSource.into()),
        };
        let observed = RecordedStatements::new(Some(source), self.sources);
        let rows = observed.queries();
        if rows.len() != display.queries.len()
            || rows.iter().zip(&display.queries).any(|(q, d)| !same_display_key(q, d))
        {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        let profile = self.engine.spec();
        let rules = self.policies.plan_for_engine(self.engine);
        let mut candidates: Vec<_> = indexed_app_queries(rows, profile)
            .filter(|(_, q)| q.total_time_ms > 0.0)
            .map(|(position, q)| Candidate {
                observed: q,
                display: &display.queries[position],
                is_history: observed.is_history(q),
                statement_share: source.statement_share(q),
            })
            .collect();
        candidates
            .sort_by(|a, b| a.is_history.cmp(&b.is_history).then(b.statement_share.total_cmp(&a.statement_share)));
        let grammar = profile.grammar();
        Ok(candidates
            .into_iter()
            .take(n)
            .map(|c| {
                let q = c.display;
                DigestTopQuery {
                    id: q.id.clone(),
                    label: rules.query_handle_of(q).words(),
                    statement: one_line(&q.text, grammar),
                    tables: sql::tables_in_for_grammar(&q.text, grammar),
                    object: q.object_name.clone(),
                    db_time_share: (source.total_time_ms > 0.0).then(|| c.statement_share.min(1.0)),
                    total_ms: c.observed.total_time_ms,
                    runs: c.observed.executions,
                    mean_ms: source.statement_mean_ms(c.observed),
                    stopped: c.is_history && query_stopped(source, c.observed, observed.complete).is_some(),
                    findings: findings
                        .iter()
                        .map(|input| input.evidence)
                        .filter(|finding| finding.is_actionable())
                        .filter(|finding| {
                            (finding.subject.kind == SubjectKind::Query && finding.subject.name == q.id)
                                || finding.queries.iter().any(|reference| reference.id == q.id)
                        })
                        .map(|finding| finding.id.to_string())
                        .collect(),
                }
            })
            .collect())
    }
}

/// Native recommendations follow the advisor’s ranked lists. Count every recommendation before capping each list.
pub fn compose_index_advice(
    advice: IndexAdvice,
    native_creates: Vec<DigestIndexCreate>,
    native_drops: Vec<DigestIndexDrop>,
    top: usize,
) -> DigestIndexAdvice {
    let create_total = (advice.candidates.len() + native_creates.len()) as u32;
    let drop_total = (advice.cleanups.len() + native_drops.len()) as u32;
    let create = advice
        .candidates
        .into_iter()
        .map(|candidate| DigestIndexCreate {
            table: format!("{}.{}", candidate.schema, candidate.table),
            keys: candidate.keys,
            include: candidate.include,
            source: culprit_model::wire_name(&candidate.source),
            reason: candidate.reason,
            db_time_share: candidate.db_time_share,
            sql: candidate.sql,
            finding: candidate.finding_id,
        })
        .chain(native_creates)
        .take(top)
        .collect();
    let drop = advice
        .cleanups
        .into_iter()
        .map(|cleanup| DigestIndexDrop {
            kind: culprit_model::wire_name(&cleanup.kind),
            table: format!("{}.{}", cleanup.schema, cleanup.table),
            index: cleanup.index,
            keys: cleanup.keys,
            other: cleanup.other,
            size_bytes: cleanup.size_bytes,
            reason: cleanup.reason,
            sql: cleanup.sql,
            finding: cleanup.finding_id,
        })
        .chain(native_drops)
        .take(top)
        .collect();
    DigestIndexAdvice { create, create_total, drop, drop_total, counters: advice.counters, notes: advice.notes }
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
) -> DigestDeadlocks {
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
) -> DigestDeadlocks {
    let Some(d) = report else {
        return DigestDeadlocks {
            note: Some(missing_note.unwrap_or_else(|| t!("view.digest.deadlocks.none_exposed"))),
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
    let ours: Vec<&Deadlock> = d.deadlocks.iter().collect();
    // Most recent first, so each group's first deadlock is its latest.
    let mut group_index = BTreeMap::new();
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
fn grouped<Facts>(active: &[&DigestFindingInput<'_, Facts>], top: usize) -> Vec<DigestFinding> {
    type Group<'a> = (Option<(SubjectKind, &'a str)>, DigestFinding);
    let mut out: Vec<Group<'_>> = Vec::new();
    for f in active {
        let subject = &f.evidence.subject;
        let k = matches!(subject.kind, SubjectKind::Query | SubjectKind::Table | SubjectKind::Index)
            .then_some((subject.kind, subject.name.as_str()));
        if let Some(group) = out.iter_mut().find(|(other, _)| k.is_some() && *other == k) {
            group.1.also.push(f.display_title.to_string());
        } else if out.len() < top {
            out.push((k, finding_item(f, None)));
        }
    }
    out.into_iter().map(|(_, item)| item).collect()
}

/// Database time in the last 24 hours and the 24 hours before, from the timeline. Buckets that straddle a cut count in
/// proportion. `None` without a timeline or under a day of it; no day before when the history is shorter than two.
pub fn day_over_day<P, C, V, W>(w: &Workload<P, C, V, W>) -> Option<DigestDay> {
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
    Some(DigestDay {
        last_ms: within(end - DAY, end)?,
        before_ms: (covered >= 2.0 * DAY - SLACK).then(|| within(end - 2.0 * DAY, end - DAY)).flatten(),
    })
}

/// "Database time: 2.1 h in the last 24 hours, up 35% from the 24 hours before (1.6 h)."
pub fn day_sentence(d: &DigestDay) -> String {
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

fn finding_item<Facts>(input: &DigestFindingInput<'_, Facts>, was: Option<Severity>) -> DigestFinding {
    let evidence = input.evidence;
    DigestFinding {
        detail: None,
        plan_baseline: input.plan_baseline.cloned(),
        check: evidence.check.to_string(),
        queries: evidence.queries.iter().map(|query| query.id.clone()).collect(),
        id: evidence.id.to_string(),
        title: input.display_title.to_string(),
        severity: evidence.severity,
        actionability: evidence.actionability,
        verification_basis: evidence.verification_basis,
        db_time_share: evidence.impact.db_time_share,
        impact: input.display_impact.to_string(),
        was,
        also: Vec::new(),
        count: input.event_count,
        count_since: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{finding::Actionability, workload::Timeline};

    fn evidence(subject: &str) -> Finding<()> {
        use culprit_model::finding::{Category, Confidence, Impact, Subject};
        let check = culprit_model::CheckId::parse("test").unwrap();
        Finding {
            id: culprit_model::FindingId::new(&check, subject).unwrap(),
            check,
            category: Category::Queries,
            severity: Severity::Medium,
            actionability: Actionability::NeedsAttention,
            confidence: Confidence::High,
            title: "PRIVATE_TITLE".into(),
            summary: "PRIVATE_SUMMARY".into(),
            subject: Subject { kind: SubjectKind::Query, name: subject.into() },
            impact: Impact { label: "PRIVATE_IMPACT".into(), ..Default::default() },
            metrics: vec![],
            queries: vec![],
            fix: None,
            verify: vec![],
            verification_basis: VerificationBasis::Rescan,
            caveats: vec![],
            last_seen: None,
            inactive: false,
            facts: (),
        }
    }

    fn projected(finding: &Finding<()>) -> DigestFindingInput<'_, ()> {
        DigestFindingInput {
            evidence: finding,
            display_title: "shared title",
            display_impact: "shared impact",
            event_count: None,
            plan_baseline: None,
        }
    }

    #[test]
    fn recovery_needs_assessed_absence_and_never_uses_counter_or_stopped_rows() {
        let before = [
            evidence("confirmed"),
            evidence("unknown"),
            evidence("present"),
            Finding { verification_basis: VerificationBasis::CounterChange, ..evidence("counter") },
            Finding { actionability: Actionability::Information, ..evidence("context") },
        ];
        let prior =
            DigestBaseline::from_scan(ScanReference::dated("2026-01-01T00:05:00Z"), before.iter().map(projected));
        let stopped = Finding { inactive: true, ..evidence("present") };
        let changes = prior.changes(
            &[projected(&stopped)],
            &[],
            5,
            |finding| {
                assert!(matches!(finding.id.as_str(), "test:confirmed" | "test:unknown"));
                finding.id == "test:confirmed"
            },
            |_, _, _| panic!("inactive evidence cannot authorize event deltas"),
        );
        assert_eq!(changes.fixed.len(), 1);
        assert_eq!(changes.fixed[0].id, "test:confirmed");
        assert_eq!(changes.fixed[0].title, "shared title");
        assert_eq!(changes.fixed[0].impact, "shared impact");
    }

    #[test]
    fn ambiguous_or_imported_event_evidence_cannot_authorize_growth() {
        let repeated = [evidence("same"), evidence("same")];
        let reference = ScanReference::dated("2026-01-01T00:05:00Z");
        let inputs = repeated.each_ref().map(projected);
        for (prior, current) in [
            (DigestBaseline::from_scan(reference.clone(), repeated.iter().map(projected)), &inputs[..1]),
            (DigestBaseline::from_scan(reference.clone(), repeated[..1].iter().map(projected)), &inputs[..]),
            (DigestBaseline::import(reference.clone(), vec![finding_item(&inputs[0], None)]), &inputs[..1]),
        ] {
            let active = current.iter().collect::<Vec<_>>();
            let changes =
                prior.changes(current, &active, 3, |_| false, |_, _, _| panic!("missing or duplicated original"));
            assert!(changes.again.is_empty());
        }
    }

    #[test]
    fn event_growth_uses_the_matching_scan_and_active_finding_even_after_reordering() {
        let before = [evidence("rising"), evidence("flat")];
        let reference = ScanReference { id: Some("previous".into()), ..ScanReference::dated("2026-01-01T00:05:00Z") };
        let prior = DigestBaseline::from_scan(reference.clone(), before.iter().map(projected));
        let now = [evidence("new"), evidence("flat"), evidence("rising")];
        let current = now.each_ref().map(projected);
        let active = current.iter().collect::<Vec<_>>();
        let changes = prior.changes(
            &current,
            &active,
            3,
            |_| panic!("both original events are present"),
            |finding, prior_finding, selected| {
                assert_eq!(selected, &reference);
                assert_eq!(prior_finding.id, finding.id);
                match finding.subject.name.as_str() {
                    "rising" => Some(3.0),
                    "flat" => Some(0.0),
                    _ => panic!("a new finding has no earlier observation"),
                }
            },
        );
        assert_eq!(changes.new.len(), 1);
        assert_eq!(changes.new[0].id, "test:new");
        assert_eq!(changes.again.len(), 1);
        assert_eq!(changes.again[0].id, "test:rising");
        assert_eq!(changes.again[0].count_since, Some(3.0));
        assert_eq!(changes.again[0].title, "shared title");
    }

    #[test]
    fn a_baseline_keeps_recovery_evidence_but_never_carries_prior_display_details() {
        let finding = DigestFinding {
            id: "plan_regression:42".into(),
            check: "plan_regression".into(),
            title: "Plan regression".into(),
            severity: Severity::High,
            actionability: Actionability::NeedsAttention,
            verification_basis: VerificationBasis::Rescan,
            db_time_share: Some(0.35),
            impact: "35%".into(),
            was: None,
            also: Vec::new(),
            count: None,
            count_since: None,
            queries: vec!["42".into()],
            plan_baseline: Some(PlanBaseline {
                query: "42".into(),
                mean_ms: 20.0,
                observed_until: "2026-01-01T00:00:00Z".into(),
            }),
            detail: None,
        };
        let mut submitted = finding.clone();
        submitted.detail = Some(culprit_model::reports::digest::DigestDetail {
            confidence: "high".into(),
            summary: "PRIVATE_PREVIOUS_SUMMARY".into(),
            metrics: Vec::new(),
            queries: Vec::new(),
            fix: None,
            verify: Vec::new(),
            caveats: Vec::new(),
        });

        let prior = DigestBaseline::<()>::import(ScanReference::dated("2026-01-01T00:05:00Z"), vec![submitted]);
        assert_eq!(prior.findings, vec![finding]);
    }

    #[test]
    fn day_sentence_scales_across_regimes() {
        let up_times = day_sentence(&DigestDay { last_ms: 60_000.0, before_ms: Some(20_000.0) });
        assert!(up_times.contains("3.0"), "{up_times}");
        let same = day_sentence(&DigestDay { last_ms: 10_000.0, before_ms: Some(10_500.0) });
        assert!(same.contains("about the same"), "{same}");
        let last_only = day_sentence(&DigestDay { last_ms: 2_400.0, before_ms: None });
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
            eviction_rounds: None,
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

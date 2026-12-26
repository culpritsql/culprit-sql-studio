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
    CheckAssessment, Environment, FindingId, Severity, SnapshotBase, UtcInstant,
    check_evidence::unlisted_findings,
    deadlock::{Deadlock, DeadlockPattern, DeadlockReport},
    dialect::GrammarProfile,
    finding::{Finding, SubjectKind, VerificationBasis},
    format,
    identity::ScanReference,
    sql, t,
    time::MeasurementContext,
    workload::{Workload, family::StatementId},
};

/// A statement this long is cut: enough to recognise it in a chat message, where the label says what it does.
pub const STATEMENT_CHARS: usize = 160;

const DAY: f64 = 24.0 * 3600.0;

/// Compare and group using the original evidence. Only the projected words can enter the digest.
pub struct DigestFindingInput<'a, Facts> {
    pub evidence: &'a Finding<Facts>,
    pub display_title: &'a str,
    pub display_impact: &'a str,
    pub event_count: Option<f64>,
    pub plan_baseline: Option<&'a PlanBaseline>,
    pub recorded_work: Option<&'a StatementId>,
}

/// A display finding may explain a change, but a counter increase also needs the
/// exact original finding from the selected scan. Repeated IDs cannot select one.
pub struct DigestBaseline<'a, Facts> {
    reference: ScanReference,
    findings: Vec<DigestFinding>,
    unlisted: Vec<FindingId>,
    originals: BTreeMap<&'a str, Option<&'a Finding<Facts>>>,
}

fn record_original<'a, Facts>(
    originals: &mut BTreeMap<&'a str, Option<&'a Finding<Facts>>>,
    finding: &'a Finding<Facts>,
) {
    originals.entry(finding.id.as_str()).and_modify(|previous| *previous = None).or_insert(Some(finding));
}

impl<'a, Facts> DigestBaseline<'a, Facts> {
    pub fn from_scan(
        reference: ScanReference,
        findings: impl Iterator<Item = DigestFindingInput<'a, Facts>>,
        assessments: &[CheckAssessment],
    ) -> Self {
        let mut originals = BTreeMap::new();
        let findings = findings
            .filter(|input| !input.evidence.inactive)
            .map(|input| {
                record_original(&mut originals, input.evidence);
                finding_item(&input, None)
            })
            .collect();
        Self { reference, findings, unlisted: unlisted(assessments), originals }
    }

    /// Imported digests have no private scan ID. Never reuse their display details for a later scan.
    pub fn published(previous: &Digest) -> Self {
        let reference =
            ScanReference { id: None, taken_at: previous.taken_at.clone(), database: previous.identity.clone() };
        Self { unlisted: previous.unlisted.clone(), ..Self::import(reference, previous.findings.clone()) }
    }

    fn import(reference: ScanReference, mut findings: Vec<DigestFinding>) -> Self {
        for finding in &mut findings {
            finding.detail = None;
        }
        Self { reference, findings, unlisted: Vec::new(), originals: BTreeMap::new() }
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
        // Another check can speak for the same statement now.
        let before = |input: &DigestFindingInput<'_, Facts>| {
            let same =
                || self.findings.iter().find(|prior| is_same_work(prior.recorded_work.as_ref(), input.recorded_work));
            previous.get(input.evidence.id.as_str()).copied().or_else(same)
        };
        // A stopped or informational finding is still present in the new scan.
        let mut present = BTreeMap::new();
        for input in current {
            record_original(&mut present, input.evidence);
        }
        DigestChanges {
            taken_at: self.reference.taken_at.clone(),
            new: active
                .iter()
                .filter(|input| !self.unlisted.contains(&input.evidence.id))
                .filter(|input| {
                    before(input)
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
                        && !current.iter().any(|input| is_same_work(prior.recorded_work.as_ref(), input.recorded_work))
                        && absence_assessed(prior)
                })
                .take(top)
                .cloned()
                .collect(),
            worse: active
                .iter()
                .filter_map(|input| {
                    if self.unlisted.contains(&input.evidence.id) {
                        let note = Some(t!("model.verify.listed_again"));
                        return Some(DigestFinding { note, ..finding_item(input, None) });
                    }
                    let prior = before(input)?;
                    (input.event_count.is_none()
                        && prior.actionability.is_actionable()
                        && input.evidence.severity > prior.severity)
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
    pub assessments: &'a [CheckAssessment],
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

fn unlisted(assessments: &[CheckAssessment]) -> Vec<FindingId> {
    assessments.iter().flat_map(|assessment| &assessment.unlisted).cloned().collect()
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
        unlisted: unlisted(input.assessments),
        unlisted_note: unlisted_findings(input.assessments),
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
                    label: rules.query_handle_of(q, grammar).words(),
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
            reason: candidate.reason.to_string(),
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
            reason: cleanup.reason.to_string(),
            sql: cleanup.sql,
            finding: cleanup.finding_id,
        })
        .chain(native_drops)
        .take(top)
        .collect();
    DigestIndexAdvice {
        create,
        create_total,
        drop,
        drop_total,
        counters: advice.counters.to_string(),
        notes: advice.notes.iter().map(ToString::to_string).collect(),
    }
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
                    .chain(d.note.as_ref().map(ToString::to_string))
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            ..DigestDeadlocks::default()
        };
    }
    let missing_history = d.recent_only && d.deadlocks.is_empty();
    let unknown = missing_history || d.deadlocks.is_empty() && (d.counted.is_some() || d.note.is_some());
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
        new_since: after
            .filter(|_| !missing_history)
            .map(|after| ours.iter().filter(|x| at(&x.at).is_some_and(|t| t > after)).count() as u32),
        patterns: groups,
        note: if d.recent_only {
            Some(crate::deadlocks::limited_history_note(d.note.as_ref()))
        } else {
            d.note.as_ref().map(ToString::to_string)
        },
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
    let series = super::database_time::DatabaseTime::from_workload(w)?;
    let end = series.end();
    let day = |until| series.within(until - DAY, until)?.complete_total();
    Some(DigestDay { last_ms: day(end)?, before_ms: day(end - DAY) })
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
        t!("view.digest.day.up_times", ratio = format::digits(format!("{ratio:.1}")))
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

fn is_same_work(prior: Option<&StatementId>, now: Option<&StatementId>) -> bool {
    prior.is_some() && prior == now
}

fn finding_item<Facts>(input: &DigestFindingInput<'_, Facts>, was: Option<Severity>) -> DigestFinding {
    let evidence = input.evidence;
    DigestFinding {
        detail: None,
        plan_baseline: input.plan_baseline.cloned(),
        recorded_work: input.recorded_work.cloned(),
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
        note: None,
        also: Vec::new(),
        count: input.event_count,
        count_since: None,
    }
}

#[cfg(test)]
mod tests;

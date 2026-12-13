//! The digest: one report, compared with the previous one when there is one, in the few facts a scheduled job posts.

use culprit_model::reports::advice::IndexAdvice;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use crate::analysis::checks::identities::{tuning_create_index_finding_id, tuning_drop_index_finding_id};
use crate::{
    Digest, DigestChanges, DigestCounts, DigestDay, DigestDeadlockPattern, DigestDeadlocks, DigestFinding,
    DigestIndexAdvice, DigestIndexCreate, DigestIndexDrop, DigestTopQuery, Finding, PlanBaseline, Report,
};
#[cfg(test)]
use culprit_checks::views::digest::STATEMENT_CHARS;
use culprit_checks::views::digest::{
    self as portable, ComparisonEvidence, DigestBaseline, DigestChangesOutput, DigestComposeInput, DigestCountsOutput,
    DigestDayOutput, DigestDeadlockPatternOutput, DigestDeadlocksOutput, DigestFindingInput, DigestFindingOutput,
    DigestIndexAdviceOutput, DigestIndexCreateOutput, DigestIndexDropOutput, DigestOutput, DigestQueryCandidate,
    DigestTopQueryOutput,
};
#[cfg(test)]
use culprit_model::Severity;
use culprit_model::engine_access::{CheckPlans, EngineAccess};
#[cfg(test)]
use culprit_model::finding::SubjectKind;
use culprit_model::reports::advice::CleanupKind;
use culprit_model::{Profile, t};

#[cfg(test)]
fn day_over_day<P, C, V, W, T>(w: &culprit_model::workload::Workload<P, C, V, W, T>) -> Option<DigestDay> {
    portable::day_over_day(w).map(map_day)
}

#[cfg(test)]
fn day_sentence(d: &DigestDay) -> String {
    portable::day_sentence(&DigestDayOutput { last_ms: d.last_ms, before_ms: d.before_ms })
}

pub fn digest_in(
    report: &Report,
    previous: Option<&Report>,
    top: usize,
    top_queries: usize,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
) -> culprit_model::error::Result<Digest> {
    DigestView::original(report).digest(previous.map(DigestView::original).as_ref(), top, top_queries, engine, plans)
}

pub fn digest_since_in(
    report: &Report,
    previous: &Digest,
    top: usize,
    top_queries: usize,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
) -> culprit_model::error::Result<Digest> {
    DigestView::original(report).since(previous, top, top_queries, engine, plans)
}

/// Decision evidence and display fields for the same scan. Redaction never changes
/// eligibility, ranking, absence evidence, event baselines, or the findings chosen.
pub struct DigestView<'a> {
    report: &'a Report,
    snapshot: Cow<'a, crate::SnapshotDraft>,
    findings: Cow<'a, [Finding]>,
    headline: Cow<'a, str>,
    project_advice_messages: fn(&mut IndexAdvice),
}

impl<'a> DigestView<'a> {
    fn original(report: &'a Report) -> Self {
        Self {
            report,
            snapshot: Cow::Borrowed(&report.snapshot),
            findings: Cow::Borrowed(&report.findings),
            headline: Cow::Borrowed(&report.summary.headline),
            project_advice_messages: |_| {},
        }
    }

    /// Keep private join keys until the publisher can issue scoped public IDs.
    /// The intermediate view is deliberately not serializable.
    pub fn for_publication(
        source: &crate::ResolvedReport<'a>,
        project_advice_messages: fn(&mut IndexAdvice),
    ) -> culprit_model::error::Result<Self> {
        let report = source.wire();
        let snapshot = crate::redact::redact_snapshot_in(source.snapshot())?;
        let findings = report
            .findings
            .iter()
            .map(|finding| crate::redact::redact_finding_in(finding, source.snapshot()))
            .collect::<culprit_model::error::Result<Vec<_>>>()?;
        let headline = report
            .summary
            .headline_message
            .clone()
            .map(|mut message| {
                culprit_model::redact::redact_recorded_message(&mut message, &|_| {
                    culprit_model::REDACTED_PLACEHOLDER.into()
                });
                message.render()
            })
            .unwrap_or_else(|| culprit_model::REDACTED_PLACEHOLDER.into());
        Ok(Self {
            report,
            snapshot: Cow::Owned(snapshot),
            findings: Cow::Owned(findings),
            headline: Cow::Owned(headline),
            project_advice_messages,
        })
    }

    pub fn snapshot(&self) -> &crate::SnapshotDraft {
        &self.snapshot
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    fn inputs(&self) -> impl Iterator<Item = DigestFindingInput<'_, PlanBaseline>> {
        self.report.findings.iter().zip(self.findings()).map(|(raw, display)| finding_input(raw, display))
    }

    pub fn digest(
        &self,
        previous: Option<&Self>,
        top: usize,
        top_queries: usize,
        engine: EngineAccess,
        plans: CheckPlans<'_>,
    ) -> culprit_model::error::Result<Digest> {
        let baseline = previous
            .filter(|p| p.report.snapshot.report_comparison(&self.report.snapshot).allows_comparison())
            .map(|p| {
                let findings =
                    p.inputs().filter(|f| !f.inactive).map(|f| map_finding(portable::finding_item(&f, None))).collect();
                (culprit_model::identity::ScanReference::of(&p.report.snapshot), findings)
            });
        build(self, baseline, top, top_queries, engine, plans)
    }

    pub fn since(
        &self,
        previous: &Digest,
        top: usize,
        top_queries: usize,
        engine: EngineAccess,
        plans: CheckPlans<'_>,
    ) -> culprit_model::error::Result<Digest> {
        // An imported digest can only carry the published identity.
        let baseline = previous.comparison(self.snapshot()).allows_comparison().then(|| {
            (
                culprit_model::identity::ScanReference {
                    id: None,
                    taken_at: previous.taken_at.clone(),
                    database: previous.identity.clone(),
                },
                previous.findings.clone(),
            )
        });
        build(self, baseline, top, top_queries, engine, plans)
    }
}

type Baseline = (culprit_model::identity::ScanReference, Vec<DigestFinding>);

fn select_comparison_evidence(report: &Report, baseline: Option<&Baseline>) -> ComparisonEvidence {
    let Some((reference, previous)) = baseline else { return ComparisonEvidence::default() };
    let assessed_absences: BTreeSet<usize> = previous
        .iter()
        .enumerate()
        .filter(|(_, finding)| {
            finding.actionability.is_actionable()
                && finding.verification_basis != culprit_model::finding::VerificationBasis::CounterChange
                && finding.count.is_none()
                && !report.findings.iter().any(|current| *current.id == *finding.id)
                && absence_assessed(report, finding)
        })
        .map(|(index, _)| index)
        .collect();
    let repeated_events: BTreeMap<usize, f64> = report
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
    ComparisonEvidence { assessed_absences, repeated_events }
}

fn build(
    view: &DigestView<'_>,
    baseline: Option<Baseline>,
    top: usize,
    top_queries: usize,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
) -> culprit_model::error::Result<Digest> {
    let report = view.report;
    let mut advice = crate::analysis::index_advice_in(report, engine, plans)?;
    (view.project_advice_messages)(&mut advice);
    let finding_inputs: Vec<_> = view.inputs().collect();
    let active_inputs: Vec<&DigestFindingInput<'_, PlanBaseline>> =
        finding_inputs.iter().filter(|f| f.is_actionable()).collect();
    let active_core: Vec<&Finding> = report.findings.iter().filter(|f| f.is_actionable()).collect();
    let previous_at =
        baseline.as_ref().and_then(|(reference, _)| culprit_model::UtcInstant::parse(&reference.taken_at).ok());
    let paired = view.snapshot.checked_pair()?;
    let comparison = select_comparison_evidence(report, baseline.as_ref());
    let portable_baseline = baseline.map(|(reference, findings)| DigestBaseline {
        taken_at: reference.taken_at,
        findings: findings.into_iter().map(digest_finding_to_output).collect(),
    });
    let top_queries_out = heaviest_queries(view, &active_inputs, top_queries, engine.profile())?;
    let index_advice_out = index_advice(report, advice, &active_core, top);
    let deadlocks_out =
        deadlocks(view, previous_at.as_ref().map(culprit_model::UtcInstant::as_str), top, engine.profile());

    let output = portable::compose(DigestComposeInput {
        base: paired.base(),
        findings: &finding_inputs,
        headline: &view.headline,
        measurement: view.snapshot.identified_measurement(),
        comparison,
        baseline: portable_baseline,
        top_queries: top_queries_out,
        index_advice: index_advice_out,
        deadlocks: deadlocks_out,
        top,
    });
    Ok(map_digest(output))
}

fn finding_input<'a>(f: &'a Finding, display: &'a Finding) -> DigestFindingInput<'a, PlanBaseline> {
    DigestFindingInput {
        id: f.id.as_str(),
        title: &display.title,
        severity: f.severity,
        actionability: f.actionability,
        verification_basis: f.verification_basis,
        inactive: f.inactive,
        subject_kind: f.subject.kind,
        subject_name: &f.subject.name,
        db_time_share: f.impact.db_time_share,
        impact_label: &display.impact.label,
        check: &f.check,
        queries: f.queries.iter().map(|q| q.id.as_str()).collect(),
        event_count: event_count(f),
        plan_baseline: f.facts.plan_baseline.as_ref(),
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

fn heaviest_queries(
    view: &DigestView<'_>,
    active: &[&DigestFindingInput<'_, PlanBaseline>],
    n: usize,
    profile: &Profile,
) -> culprit_model::error::Result<Vec<DigestTopQueryOutput>> {
    let s = &view.report.snapshot;
    let Some(w) = &s.workload else { return Ok(Vec::new()) };
    let mut candidates = Vec::new();
    for (position, q) in crate::analysis::support::indexed_app_queries(s, profile) {
        let query = view
            .snapshot
            .queries()
            .get(position)
            .filter(|masked| masked.id == q.id)
            .ok_or(culprit_model::EngineRefusal::InvalidSource)?;
        candidates.push(DigestQueryCandidate {
            query,
            is_history: crate::analysis::query_is_history(s, q),
            stopped: crate::analysis::query_stopped(s, q).is_some(),
            statement_share: w.statement_share(q),
            statement_mean_ms: w.statement_mean_ms(q),
        });
    }
    Ok(portable::heaviest_queries(candidates, active, w.total_time_ms, profile.grammar(), n))
}

/// The index advisor's plan, capped at `top` per list, with Azure SQL's own recommendations after it.
fn index_advice(report: &Report, advice: IndexAdvice, active: &[&Finding], top: usize) -> DigestIndexAdviceOutput {
    let mut create: Vec<DigestIndexCreateOutput> = advice
        .candidates
        .iter()
        .map(|c| DigestIndexCreateOutput {
            table: format!("{}.{}", c.schema, c.table),
            keys: c.keys.clone(),
            include: c.include.clone(),
            source: culprit_model::wire_name(&c.source),
            reason: c.reason.clone(),
            db_time_share: c.db_time_share,
            sql: c.sql.clone(),
            finding: c.finding_id.clone(),
        })
        .collect();
    let mut drop: Vec<DigestIndexDropOutput> = advice
        .cleanups
        .iter()
        .map(|c| DigestIndexDropOutput {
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
    let kept = |id: Option<culprit_model::FindingId>| {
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
            create.push(DigestIndexCreateOutput {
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
            drop.push(DigestIndexDropOutput {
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
    portable::compose_index_advice(create, drop, advice.counters, advice.notes, top)
}

fn deadlocks(view: &DigestView<'_>, previous_at: Option<&str>, top: usize, profile: &Profile) -> DigestDeadlocksOutput {
    let s = view.snapshot();
    let missing_note = s.deadlocks.is_none().then(|| {
        s.source_problem(&[culprit_model::coverage::sources::DEADLOCKS]).or_else(|| {
            s.notes
                .iter()
                .find(|n| {
                    culprit_model::coverage::same_source(culprit_model::coverage::sources::DEADLOCKS, &n.collector)
                })
                .map(|n| n.message.to_string())
        })
    });
    portable::projected_deadlocks(
        s.deadlocks.as_ref(),
        view.report.snapshot.deadlocks.as_ref(),
        missing_note.flatten(),
        previous_at,
        top,
        |statement| portable::one_line(statement, profile.grammar()),
    )
}

/// The original retained total, independent of whether its native population can be compared across captures.
fn event_count(f: &Finding) -> Option<f64> {
    let metric = match f.facts.refine_role {
        Some(culprit_model::finding::FindingRole::LockEscalations) => crate::analysis::signals::ESCALATIONS_METRIC,
        _ => return None,
    };
    f.metrics.iter().find(|m| m.is(metric)).map(|m| m.value)
}

/// Reuse the native per-index comparison only for the exact prior scan selected by this digest.
fn event_count_since(
    report: &Report,
    finding: &Finding,
    previous: &culprit_model::identity::ScanReference,
) -> Option<f64> {
    if finding.facts.refine_role != Some(culprit_model::finding::FindingRole::LockEscalations)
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

fn digest_finding_to_output(f: DigestFinding) -> DigestFindingOutput<PlanBaseline> {
    DigestFindingOutput {
        id: f.id,
        title: f.title,
        severity: f.severity,
        actionability: f.actionability,
        verification_basis: f.verification_basis,
        db_time_share: f.db_time_share,
        impact: f.impact,
        was: f.was,
        also: f.also,
        count: f.count,
        count_since: f.count_since,
        check: f.check,
        queries: f.queries,
        plan_baseline: f.plan_baseline,
    }
}

fn map_day(d: DigestDayOutput) -> DigestDay {
    DigestDay { last_ms: d.last_ms, before_ms: d.before_ms }
}

fn map_counts(c: DigestCountsOutput) -> DigestCounts {
    DigestCounts { active: c.active, high: c.high, medium: c.medium, low: c.low, stopped: c.stopped }
}

fn map_finding(f: DigestFindingOutput<PlanBaseline>) -> DigestFinding {
    DigestFinding {
        id: f.id,
        title: f.title,
        severity: f.severity,
        actionability: f.actionability,
        verification_basis: f.verification_basis,
        db_time_share: f.db_time_share,
        impact: f.impact,
        was: f.was,
        also: f.also,
        detail: None,
        count: f.count,
        count_since: f.count_since,
        check: f.check,
        queries: f.queries,
        plan_baseline: f.plan_baseline,
    }
}

fn map_changes(c: DigestChangesOutput<PlanBaseline>) -> DigestChanges {
    DigestChanges {
        taken_at: c.taken_at,
        new: c.new.into_iter().map(map_finding).collect(),
        fixed: c.fixed.into_iter().map(map_finding).collect(),
        worse: c.worse.into_iter().map(map_finding).collect(),
        again: c.again.into_iter().map(map_finding).collect(),
    }
}

fn map_top_query(q: DigestTopQueryOutput) -> DigestTopQuery {
    DigestTopQuery {
        id: q.id,
        label: q.label,
        statement: q.statement,
        tables: q.tables,
        object: q.object,
        db_time_share: q.db_time_share,
        total_ms: q.total_ms,
        runs: q.runs,
        mean_ms: q.mean_ms,
        stopped: q.stopped,
        findings: q.findings,
    }
}

fn map_index_advice(a: DigestIndexAdviceOutput) -> DigestIndexAdvice {
    DigestIndexAdvice {
        create: a
            .create
            .into_iter()
            .map(|c| DigestIndexCreate {
                table: c.table,
                keys: c.keys,
                include: c.include,
                source: c.source,
                reason: c.reason,
                db_time_share: c.db_time_share,
                sql: c.sql,
                finding: c.finding,
            })
            .collect(),
        create_total: a.create_total,
        drop: a
            .drop
            .into_iter()
            .map(|c| DigestIndexDrop {
                kind: c.kind,
                table: c.table,
                index: c.index,
                keys: c.keys,
                other: c.other,
                size_bytes: c.size_bytes,
                reason: c.reason,
                sql: c.sql,
                finding: c.finding,
            })
            .collect(),
        drop_total: a.drop_total,
        counters: a.counters,
        notes: a.notes,
    }
}

fn map_deadlocks(d: DigestDeadlocksOutput) -> DigestDeadlocks {
    DigestDeadlocks {
        count: d.count,
        counted: d.counted,
        counted_since: d.counted_since,
        since_hours: d.since_hours,
        source: d.source,
        latest_at: d.latest_at,
        new_since: d.new_since,
        patterns: d
            .patterns
            .into_iter()
            .map(|p: DigestDeadlockPatternOutput| DigestDeadlockPattern {
                pattern: p.pattern,
                label: p.label,
                count: p.count,
                latest_at: p.latest_at,
                tables: p.tables,
                statements: p.statements,
                lock_modes: p.lock_modes,
                headline: p.headline,
                fix: p.fix,
            })
            .collect(),
        note: d.note,
    }
}

fn map_digest(d: DigestOutput<PlanBaseline>) -> Digest {
    Digest {
        identity: d.identity,
        measurement: d.measurement,
        connection: d.connection,
        server: d.server,
        database: d.database,
        environment: d.environment,
        taken_at: d.taken_at,
        server_started_at: d.server_started_at,
        window: d.window,
        headline: d.headline,
        database_time: d.database_time,
        day: d.day.map(map_day),
        counts: map_counts(d.counts),
        since: d.since.map(map_changes),
        top: d.top.into_iter().map(map_finding).collect(),
        findings: d.findings.into_iter().map(map_finding).collect(),
        top_queries: d.top_queries.into_iter().map(map_top_query).collect(),
        index_advice: Some(map_index_advice(d.index_advice)),
        deadlocks: Some(map_deadlocks(d.deadlocks)),
    }
}

#[cfg(test)]
mod tests {
    use super::{DigestDay, Report, STATEMENT_CHARS, Severity, SubjectKind, day_over_day, day_sentence};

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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
        w.timeline = Some(culprit_model::workload::Timeline {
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
            r.findings[i].subject = culprit_model::finding::Subject { kind: SubjectKind::Query, name: "42".into() };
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
            culprit_model::finding::Category::Indexes,
            crate::analysis::support::subject(SubjectKind::Table, "dbo.orders"),
        );
        f.facts.refine_role = Some(culprit_model::finding::FindingRole::LockEscalations);
        f.title = "Row locks on orders escalated to a lock on the whole table".into();
        f.metrics = vec![culprit_model::Metric::said(
            crate::analysis::signals::ESCALATIONS_METRIC,
            count,
            culprit_model::Unit::Count,
        )];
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
                    culprit_model::engine_access::EngineAccess::admitted(owner),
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
                            culprit_model::engine_access::EngineAccess::admitted(owner),
                            crate::CheckEngines::Admitted(&roster).plans(),
                        )
                        .unwrap()
                    },
                    10,
                    5,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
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
                    culprit_model::engine_access::EngineAccess::admitted(owner),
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
        use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
        let mut index = report.snapshot.indexes[0].clone();
        index.schema = "dbo".into();
        index.table = "orders".into();
        index.contention = Some(culprit_mssql::catalog::index_operations::contention::IndexContention {
            source_owner: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Node,
                namespace: NativeIdentity::new("controlled-native-cluster"),
                native: NativeIdentity::new("controlled-native-member"),
            }),
            reset: culprit_model::time::ResetMarker::Generation("controlled-native-index-generation".into()),
            lock_escalations: count,
            ..Default::default()
        });
        report.snapshot.indexes = vec![index];
        with_escalations(report, count)
    }

    // Native identities and metrics establish the comparison independently of localized wording.
    #[test]
    fn native_event_deltas_require_the_exact_selected_parent_and_survive_localized_metrics() {
        let english_label = culprit_model::i18n::scope("en", || {
            with_native_escalations(report(), 4.0).findings.last().unwrap().metrics[0].label.clone()
        });
        let mut previous = culprit_model::i18n::scope("fr", || with_native_escalations(report(), 4.0));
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
                    culprit_model::engine_access::EngineAccess::admitted(owner),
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
                    culprit_model::engine_access::EngineAccess::admitted(owner),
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
                    culprit_model::engine_access::EngineAccess::admitted(owner),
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
    fn one_line_flattens_and_truncates() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let one_line = |text: &str| super::portable::one_line(text, owner.grammar());
        let short = one_line("SELECT\n  a,\n  b\nFROM t");
        assert_eq!(short, "SELECT a, b FROM t");
        let long = one_line(&"a ".repeat(120));
        assert!(long.chars().count() <= STATEMENT_CHARS);
        assert!(long.ends_with('…'));
        let sql = format!("SELECT [kept  name] FROM [{}]", "long_table".repeat(17));
        assert_eq!(one_line(&sql), "SELECT [kept  name] FROM…");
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
            crate::analysis::support::app_queries_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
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
                    culprit_model::engine_access::EngineAccess::admitted(owner),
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
        s.tuning = Some(culprit_mssql::workload_advice::TuningAdvice {
            recommendations: vec![culprit_mssql::workload_advice::TuningRecommendation {
                name: "IR_1".into(),
                kind: "CreateIndex".into(),
                state: Some("Active".into()),
                score: Some(64.0),
                script: Some("CREATE NONCLUSTERED INDEX [nci_1] ON [shop].[orders] ([channel], [created_at])".into()),
                index: Some(culprit_mssql::workload_advice::RecommendedIndex {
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
        assert!(
            crate::test_support::granted_suggested(
                crate::test_support::engine(&culprit_portable_roster::builtin_roster(), &report.snapshot.server.engine)
                    .spec(),
                azure.sql.as_ref()
            )
            .as_deref()
            .is_some_and(|q| q.starts_with("CREATE NONCLUSTERED INDEX [nci_1]"))
        );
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .index_advice
        .unwrap();
        let native = reduced.create.iter().find(|entry| entry.source == "azure").unwrap();
        assert!(native.sql.is_none(), "raw native scripts cannot restore withheld executable advice");
    }

    fn deadlock(at: &str, pattern: &str, objects: &[&str]) -> culprit_model::deadlock::Deadlock {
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

    fn with_deadlocks(deadlocks: Vec<culprit_model::deadlock::Deadlock>) -> Report {
        let mut r = report();
        r.snapshot.deadlocks = Some(culprit_model::deadlock::DeadlockReport {
            scope: Some(culprit_model::MeasurementScope::Database),
            deadlocks,
            source: "system_health".into(),
            since_hours: 48.0,
            ..Default::default()
        });
        r
    }

    #[test]
    fn monitoring_queries_keep_application_evidence_at_its_original_positions() {
        let mut report = report();
        let workload = report.snapshot.workload.as_mut().unwrap();
        workload.queries.truncate(4);
        for (index, query) in workload.queries.iter_mut().enumerate() {
            query.text =
                if index % 2 == 0 { "SELECT * FROM sys.objects".into() } else { "SELECT * FROM shop.orders".into() };
        }
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let source = crate::ResolvedReport::resolve(&report, &roster).unwrap();
        assert_eq!(crate::analysis::portable::application_query_positions(*source.snapshot()), [1, 3]);
        let view = super::DigestView::for_publication(&source, |_| {}).unwrap();
        let top = super::heaviest_queries(&view, &[], 4, source.snapshot().engine().spec()).unwrap();
        assert_eq!(top.len(), 2);
        for position in [1, 3] {
            assert!(top.iter().any(|q| q.id == report.snapshot.queries()[position].id));
        }
    }

    #[test]
    fn masked_deadlock_tables_do_not_merge_independent_patterns() {
        let source = with_deadlocks(vec![
            deadlock("2026-10-11T11:00:00Z", "opposite-order", &["first.orders"]),
            deadlock("2026-10-11T10:00:00Z", "opposite-order", &["second.orders"]),
            deadlock("2026-10-11T09:00:00Z", "opposite-order", &["first.orders"]),
        ]);
        let original = source.snapshot.deadlocks.as_ref().unwrap();
        let mut displayed = original.clone();
        for deadlock in &mut displayed.deadlocks {
            deadlock.objects = vec!["….orders".into()];
        }
        let result =
            super::portable::projected_deadlocks(Some(&displayed), Some(original), None, None, 10, str::to_owned);
        assert_eq!(result.count, Some(3));
        assert_eq!(result.patterns.iter().map(|p| p.count).collect::<Vec<_>>(), [2, 1]);
        assert!(result.patterns.iter().all(|pattern| pattern.tables == ["….orders"]));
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
                    culprit_model::engine_access::EngineAccess::admitted(owner),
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
                    culprit_model::engine_access::EngineAccess::admitted(owner),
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
        r.snapshot.notes.push(culprit_model::CollectorNote {
            collector: "deadlocks".into(),
            message: culprit_model::LocalizedText::raw("Reading deadlocks needs VIEW SERVER STATE."),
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
                    culprit_model::engine_access::EngineAccess::admitted(owner),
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
        assessed.status = culprit_model::check_evidence::CheckStatus::Assessed;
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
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
        f.verification_basis = culprit_model::finding::VerificationBasis::Rescan;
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
                culprit_model::engine_access::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(previous.findings[0].check, "team:policy");
        let mut after = before.clone();
        after.findings.clear();
        after.assessments = vec![
            culprit_model::check_evidence::CheckAssessment {
                check: "team".into(),
                title: String::new(),
                status: culprit_model::check_evidence::CheckStatus::Assessed,
                reason: None,
                assessed_queries: Vec::new(),
            },
            culprit_model::check_evidence::CheckAssessment {
                check: "team:policy".into(),
                title: String::new(),
                status: culprit_model::check_evidence::CheckStatus::Unavailable,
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
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .since
            .unwrap()
            .fixed
            .is_empty()
        );
        after.assessments[1].status = culprit_model::check_evidence::CheckStatus::Assessed;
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
                    culprit_model::engine_access::EngineAccess::admitted(owner),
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

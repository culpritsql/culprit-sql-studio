//! Query relationships come from recorded statement and plan identities, independently of their description.
#[cfg(test)]
use super::RefineFixture;
use super::{
    Finding, FindingRole, QueryStat, Severity, SubjectKind, coverage, format, key, merge, query_is_history, support, t,
};
use crate::RefinementDecision;
use crate::SnapshotDraft as Snapshot;
use crate::analysis::Refine;
use culprit_model::finding::FindingPlanChange;

#[derive(Clone, Copy)]
pub(super) enum Policy {
    PlanStory,
    ScanRegression,
}
impl Policy {
    fn id(self) -> &'static str {
        match self {
            Self::PlanStory => "one-plan-story",
            Self::ScanRegression => "scan-carries-regression",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::PlanStory => "one plan story per query",
            Self::ScanRegression => "a scan that came with a plan change carries the regression",
        }
    }
}
pub(super) struct Rule(pub Policy);
enum Action {
    Timeline,
    Scan(ReadChange),
}
struct Decision {
    from: usize,
    into: usize,
    action: Action,
}
struct ReadChange {
    from: String,
    to: String,
    before: f64,
    after: f64,
}
impl ReadChange {
    fn recorded(q: &QueryStat, change: &FindingPlanChange) -> Option<Self> {
        if change.from == change.to || q.plan_id.as_deref().is_some_and(|id| id != change.to) {
            return None;
        }
        let per_run = |id: &str| {
            let p = q.workload_plans().iter().find(|p| p.id == id)?;
            let reads = p.logical_reads?;
            (p.executions.is_finite() && p.executions > 0.0 && reads.is_finite() && reads >= 0.0)
                .then_some(reads / p.executions)
        };
        let (before, after) = (per_run(&change.from)?, per_run(&change.to)?);
        (after > before * 2.0).then(|| Self { from: change.from.clone(), to: change.to.clone(), before, after })
    }
    fn render(&self, history: bool) -> String {
        t!(
            "refine.queries.scan_came_with_plan_change",
            from = &self.from,
            before = format::count(self.before),
            to = &self.to,
            history = if history { "yes" } else { "no" },
            after = format::count(self.after)
        )
    }
}
fn single(f: &Finding) -> Option<&str> {
    match f.queries.as_slice() {
        [r] => Some(&r.id),
        _ => None,
    }
}
fn decide(policy: Policy, s: &Snapshot, findings: &[Finding]) -> Option<Decision> {
    let w = s.workload.as_ref()?;
    // Timeline evidence joins the engine's recommendation before that recommendation joins a sensitivity finding.
    if matches!(policy, Policy::PlanStory) {
        crate::analysis::tuning::plan_workload(s)?;
        for (into, rec) in findings.iter().enumerate().filter(|(_, f)| {
            f.facts.refine_role == Some(FindingRole::TuningAdvice) && f.facts.recommended_plan.is_some()
        }) {
            let Some(id) = single(rec).filter(|id| w.query(id).is_some()) else { continue };
            if let Some(from) = findings.iter().position(|f| {
                matches!(f.facts.refine_role, Some(FindingRole::Regression | FindingRole::PlanRegression))
                    && single(f) == Some(id)
            }) {
                return Some(Decision { from, into, action: Action::Timeline });
            }
        }
        return None;
    }
    for (from, f) in findings.iter().enumerate() {
        let Some(q) = single(f).and_then(|id| w.query(id)) else { continue };
        match policy {
            Policy::ScanRegression
                if matches!(f.facts.refine_role, Some(FindingRole::Regression | FindingRole::PlanRegression)) =>
            {
                let Some(reads) = f.facts.plan_change.as_ref().and_then(|change| ReadChange::recorded(q, change))
                else {
                    continue;
                };
                if let Some(into) = findings.iter().position(|g| {
                    matches!(g.facts.refine_role, Some(FindingRole::FilteredScan | FindingRole::MissingIndex))
                        && g.queries.iter().any(|r| r.id == q.id && r.plan_node.is_some())
                }) {
                    return Some(Decision { from, into, action: Action::Scan(reads) });
                }
            }
            _ => {}
        }
    }
    None
}
fn add_metrics(target: &mut Finding, source: &Finding) {
    for m in &source.metrics {
        let already_present = !m.key.is_empty() && target.metrics.iter().any(|metric| metric.is(&m.key));
        if !already_present {
            target.metrics.push(m.clone());
        }
    }
}
/// The step in the runs a regression finding (`source`) tells, as the finding that takes it in says it ("Query Store's
/// timeline: until …"): naming the statement where that finding is about several (`named`).
fn timeline(s: &Snapshot, source: &Finding, named: bool, access: crate::EngineAccess) -> Option<String> {
    let query = single(source)?;
    match source.facts.refine_role {
        Some(FindingRole::Regression) => crate::analysis::queries::regression_timeline_in(s, query, access),
        Some(FindingRole::PlanRegression) => {
            let wording = source.facts.plan_timeline.as_ref()?;
            if wording.query != query || source.facts.plan_change.as_ref() != Some(&wording.change) {
                return None;
            }
            Some(if named { &wording.named_query } else { &wording.single_query }.clone())
        }
        _ => None,
    }
}
impl Refine for Rule {
    fn name(&self) -> &str {
        self.0.label()
    }
    fn refine_traced_in(
        &self,
        s: &Snapshot,
        findings: &mut Vec<Finding>,
        engine: crate::EngineAccess,
        _engines: crate::CheckEngines<'_>,
    ) -> Vec<RefinementDecision> {
        self.apply(s, findings, engine)
    }
}

impl Rule {
    fn apply(&self, s: &Snapshot, findings: &mut Vec<Finding>, access: crate::EngineAccess) -> Vec<RefinementDecision> {
        let mut trace = Vec::new();
        while let Some(d) = decide(self.0, s, findings) {
            trace.push(merge::trace(self.0.id(), findings, d.from, d.into));
            let source = findings[d.from].clone();
            let absorption =
                matches!(d.action, Action::Scan(_)).then(|| merge::Absorption::decide(s, findings, d.into, d.from));
            if let Some(a) = &absorption {
                a.apply_state(findings);
            } else {
                let target = &mut findings[d.into];
                target.severity = target.severity.max(source.severity);
                target.impact.score = target.impact.score.max(source.impact.score);
                if matches!(d.action, Action::Timeline) {
                    target.impact.time_ms_per_day = target.impact.time_ms_per_day.or(source.impact.time_ms_per_day);
                }
            }
            let target = &mut findings[d.into];
            match d.action {
                Action::Timeline => {
                    if let Some(sentence) = timeline(s, &source, false, access) {
                        target.summary = format!("{} {sentence}", target.summary.trim_end());
                    }
                    add_metrics(target, &source);
                    for line in &source.verify {
                        if !target.verify.contains(line) {
                            target.verify.push(line.clone());
                        }
                    }
                    for line in &source.caveats {
                        if !target.caveats.contains(line) {
                            target.caveats.push(line.clone());
                        }
                    }
                }
                Action::Scan(reads) => {
                    let Some(q) = source.queries.first().and_then(|r| s.workload.as_ref()?.query(&r.id)) else {
                        continue;
                    };
                    let sentence = timeline(s, &source, target.queries.len() > 1, access);
                    target.summary = [target.summary.trim_end()]
                        .into_iter()
                        .chain(sentence.as_deref())
                        .chain([reads.render(query_is_history(s, q)).as_str()])
                        .collect::<Vec<_>>()
                        .join(" ");
                    add_metrics(target, &source);
                }
            }
            if let Some(a) = absorption {
                a.render(findings, None);
                a.finish(findings);
            } else {
                findings.remove(d.from);
            }
        }
        trace
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Action, Decision, Finding, FindingPlanChange, FindingRole, Policy, QueryStat, ReadChange, Refine,
        RefineFixture, RefinementDecision, Rule, Severity, SubjectKind, add_metrics, coverage, decide, format, key,
        merge, query_is_history, single, support, t, timeline,
    };
    use culprit_model::finding::Category;
    use culprit_model::{Metric, Unit};

    #[test]
    fn merged_metrics_keep_distinct_keys_even_when_their_labels_match() {
        let subject = support::subject(SubjectKind::Query, "q1");
        let mut target = support::finding("temp-spill", "q1", Category::Queries, subject.clone());
        target.metrics = vec![Metric::new("Same label", 1.0, Unit::Count).keyed("first")];
        let mut source = support::finding("big-result", "q1", Category::Queries, subject);
        source.metrics = vec![
            Metric::new("Same label", 2.0, Unit::Count).keyed("second"),
            Metric::new("Renamed label", 3.0, Unit::Count).keyed("first"),
            Metric::new("Same label", 4.0, Unit::Count),
        ];
        add_metrics(&mut target, &source);
        assert_eq!(target.metrics.iter().map(|metric| metric.value).collect::<Vec<_>>(), [1.0, 2.0, 4.0]);
    }

    // Metrics keep their declared identity independently of their translated labels.
    #[test]
    fn translated_metrics_keep_their_units_and_native_keys() {
        crate::i18n::scope("fr", || {
            let subject = support::subject(SubjectKind::Query, "q1");
            let mut source = support::finding("big-result", "q1", Category::Queries, subject.clone());
            source.metrics = vec![
                Metric::said(key!("common.metric.runs"), 30.0, Unit::Count),
                Metric::new("Lignes par exécution", 5.0, Unit::Rows),
            ];
            assert_ne!(source.metrics[0].label, "Runs");
            let mut target = support::finding("temp-spill", "q1", Category::Queries, subject);
            add_metrics(&mut target, &source);
            assert_eq!(target.metrics.len(), 2);
            assert!(target.metrics[0].is(key!("common.metric.runs")));
            assert_eq!(target.metrics[0].unit, Unit::Count);
            assert_eq!(target.metrics[1].label, "Lignes par exécution");
        });
    }
}

#[cfg(test)]
mod scope_tests {
    use super::{
        Action, Decision, Finding, FindingPlanChange, FindingRole, Policy, QueryStat, ReadChange, Refine,
        RefineFixture, RefinementDecision, Rule, Severity, SubjectKind, add_metrics, coverage, decide, format, key,
        merge, query_is_history, single, support, t, timeline,
    };
    use crate::SnapshotDraft as Snapshot;
    use crate::{QueryStoreScope, RuntimePopulationCatalog, TuningAdvice};
    use culprit_model::finding::{PlanTimelineWording, QueryRef};

    #[test]
    fn plan_story_consumes_only_narration_for_the_same_query_and_plan_change() {
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
        let access = crate::EngineAccess::admitted(roster.require(&snapshot.server.engine).unwrap());
        let query = &snapshot.queries()[0].id;
        let mut finding = support::finding(
            "extension-regression",
            query,
            crate::Category::Queries,
            support::subject(SubjectKind::Query, query),
        );
        finding.queries = vec![QueryRef { id: query.clone(), plan_node: None, note: None }];
        finding.facts.refine_role = Some(FindingRole::PlanRegression);
        let change = FindingPlanChange { from: "8".into(), to: "47".into() };
        finding.facts.plan_change = Some(change.clone());
        assert!(timeline(&snapshot, &finding, false, access).is_none());
        finding.facts.plan_timeline = Some(PlanTimelineWording {
            query: query.clone(),
            change,
            single_query: "This query changed plans.".into(),
            named_query: "The named query changed plans.".into(),
        });
        assert_eq!(timeline(&snapshot, &finding, true, access).as_deref(), Some("The named query changed plans."));
        finding.facts.plan_change.as_mut().unwrap().to = "54".into();
        assert!(timeline(&snapshot, &finding, true, access).is_none());
    }

    #[test]
    fn a_native_recommendation_does_not_absorb_another_population_timeline_or_heavy_query() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        snapshot.workload.as_mut().unwrap().population_catalog = Some(RuntimePopulationCatalog {
            membership: crate::RuntimePopulationMembership::NativeCatalog,
            source: crate::source_id::QUERY_STORE.into(),
            partitioned: false,
            requires_selection: false,
            populations: Vec::new(),
        });
        snapshot.tuning = Some(TuningAdvice { plan_scope: QueryStoreScope::Local, ..Default::default() });
        let query = &snapshot.queries()[0];
        let mut native = support::finding(
            "tuning-advice",
            "force",
            crate::Category::Queries,
            support::subject(SubjectKind::Query, &query.id),
        );
        native.queries = vec![QueryRef { id: query.id.clone(), plan_node: None, note: None }];
        native.facts.recommended_plan =
            Some(crate::FindingPlanRecommendation { plan: "8".into(), cpu_saved_share: Some(0.8) });
        native.impact.db_time_share = Some(0.9);
        native.severity = Severity::Medium;
        let mut timeline = native.clone();
        timeline.id = culprit_model::FindingId::parse("regression:original").expect("valid fixture identifier");
        timeline.check = culprit_model::CheckId::parse("regression").expect("valid fixture identifier");
        timeline.facts.refine_role = Some(FindingRole::Regression);
        timeline.facts.recommended_plan = None;
        let mut heavy = timeline.clone();
        heavy.id = culprit_model::FindingId::parse("heavy-query:original").expect("valid fixture identifier");
        heavy.check = culprit_model::CheckId::parse("heavy-query").expect("valid fixture identifier");
        heavy.facts.refine_role = Some(FindingRole::HeavyQuery);
        heavy.facts.explains_elapsed_time = None;
        heavy.impact.db_time_share = Some(0.1);
        let stories = vec![native.clone(), timeline];
        let causes = vec![native, heavy];
        for (scope, should_join) in [(QueryStoreScope::Unknown, false), (QueryStoreScope::Local, true)] {
            snapshot.tuning.as_mut().unwrap().plan_scope = scope;
            let mut findings = stories.clone();
            let trace = Rule(Policy::PlanStory).refine_fixture_traced(&snapshot, &mut findings);
            assert_eq!(!trace.is_empty(), should_join);
            // An independent measured regression can legitimately explain the heavy query. Keep it out of this
            // second assertion, which exercises whether the native recommendation itself may explain that cost.
            let mut findings = causes.clone();
            super::super::coverage::Rule(super::super::coverage::Policy::Heavy)
                .refine_fixture(&snapshot, &mut findings);
            assert_eq!(findings.iter().any(|finding| finding.check == "heavy-query"), !should_join);
        }
    }
}

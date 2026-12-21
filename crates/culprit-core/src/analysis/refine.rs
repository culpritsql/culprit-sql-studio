//! Core adapter binding `SnapshotDraft` and native proofs to `culprit_checks::refine`.

use crate::{Finding, FindingFacts, QueryStat, SnapshotDraft as Snapshot};
use culprit_check_kit::evidence::{self, complete_workload};
use culprit_checks::refine::{PortableFacts, RefinableFinding, RefineContext, RefineHost, RefineSnapshot, RefineTable};
#[cfg(test)]
use culprit_model::finding::{FindingCause, SubjectKind};

#[cfg(test)]
use crate::analysis::support;

#[cfg(test)]
use culprit_model::Severity;
#[cfg(test)]
use std::collections::BTreeMap;

#[cfg(test)]
mod coverage;
#[cfg(test)]
mod indexes;
#[cfg(test)]
mod lifecycle;
#[cfg(test)]
mod maintenance;
#[cfg(test)]
mod presentation;
#[cfg(test)]
mod queries;
#[cfg(test)]
mod review_tests;

#[cfg(test)]
use culprit_checks::refine::without_database;

#[cfg(test)]
use coverage::explained_heavy_query;
#[cfg(test)]
use lifecycle::stopped_running;
#[cfg(test)]
use presentation::caveats_repeat_nothing;

impl PortableFacts for FindingFacts {
    fn portable(&self) -> &culprit_model::finding::FindingFacts {
        &self.base
    }

    fn portable_mut(&mut self) -> &mut culprit_model::finding::FindingFacts {
        &mut self.base
    }
}

impl RefinableFinding for Finding {
    type Facts = FindingFacts;

    fn finding(&self) -> &culprit_model::finding::Finding<Self::Facts> {
        &self.base
    }

    fn finding_mut(&mut self) -> &mut culprit_model::finding::Finding<Self::Facts> {
        &mut self.base
    }
}

impl RefineTable for crate::TableStat {
    type Storage = crate::signals::TableStorage;

    fn table_stat(&self) -> &culprit_model::catalog::TableStat<Self::Storage> {
        &self.base
    }

    fn hot_updates(&self) -> Option<f64> {
        self.storage.as_ref().and_then(|storage| storage.hot_updates)
    }
}

pub(super) type CoreRefineSnapshot<'a> = RefineSnapshot<
    'a,
    culprit_portable_roster::BuiltinPlan,
    crate::signals::QueryCosts,
    crate::PlanVariant,
    crate::WaitStat,
    crate::TableStat,
>;

pub(super) fn core_snapshot<'a>(
    snapshot: &'a Snapshot,
    sizes_before: Option<&'a culprit_model::resources::SizeBaseline>,
) -> CoreRefineSnapshot<'a> {
    RefineSnapshot::new(
        &snapshot.server,
        &snapshot.tables,
        &snapshot.columns,
        sizes_before,
        snapshot.taken_at.as_str(),
        snapshot.workload.as_ref(),
        &snapshot.sources,
    )
}

type SnapshotRefinement<'a> = RefineContext<
    'a,
    Finding,
    culprit_portable_roster::BuiltinPlan,
    crate::signals::QueryCosts,
    crate::PlanVariant,
    crate::WaitStat,
    crate::TableStat,
>;

pub(super) fn with_context<R>(
    checks: &super::checks::context::CheckContext<'_>,
    f: impl FnOnce(&SnapshotRefinement<'_>) -> R,
) -> R {
    let source = checks.source;
    let rebuild = |positions: &[usize], id: &culprit_model::FindingId| {
        crate::analysis::queries::rebuild_plan_insight(checks, positions, id)
    };
    let engine = source.access();
    with_profile(
        source.wire(),
        engine.profile(),
        Some(engine),
        Some(source.plans()),
        source.policies(),
        Some(&rebuild),
        f,
    )
}

fn with_profile<R>(
    snapshot: &Snapshot,
    profile: &'static culprit_model::Profile,
    engine: Option<culprit_model::engine_access::EngineAccess>,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
    rebuild: Option<&culprit_checks::refine::RebuildPlanInsights<'_, Finding>>,
    f: impl FnOnce(&SnapshotRefinement<'_>) -> R,
) -> R {
    let owner = engine
        .map(|access| crate::engines::native_spec(access.resolved()))
        .unwrap_or_else(|| crate::engines::native_spec_for_id(profile.id));
    let inputs = owner.evidence().refinement_inputs(snapshot);
    let cx = RefineContext::new(
        core_snapshot(snapshot, snapshot.sizes_before.as_ref()),
        profile,
        plans,
        &inputs,
        RefineHost {
            dead_explains_bloat: engine
                .and_then(|access| policies.dead_explains_bloat_for(access.resolved()))
                .or_else(|| policies.dead_explains_bloat_for_id(profile.id)),
            statement_rules: engine.map(|access| policies.plan_for_engine(access.resolved())),
            history: owner.waits().history,
            rebuild_plan_insights: rebuild,
            fix_refreshes_statistics: owner.sql_lint_contribution().fix_refreshes_statistics,
        },
    );
    f(&cx)
}

#[cfg(test)]
trait RefineFixture {
    fn refine_fixture(&self, snapshot: &Snapshot, findings: &mut Vec<Finding>) {
        self.refine_fixture_traced(snapshot, findings);
    }

    fn refine_fixture_traced(
        &self,
        snapshot: &Snapshot,
        findings: &mut Vec<Finding>,
    ) -> Vec<culprit_model::refinement::RefinementDecision>;
}

#[cfg(test)]
impl RefineFixture for culprit_checks::refine::RefinePolicy {
    fn refine_fixture_traced(
        &self,
        snapshot: &Snapshot,
        findings: &mut Vec<Finding>,
    ) -> Vec<culprit_model::refinement::RefinementDecision> {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let engine = culprit_model::engine_access::EngineAccess::admitted(owner);
        let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
        // Some isolated rule fixtures deliberately omit a complete catalog.
        // Open a scan only when a rule needs to rerun an actual plan diagnosis.
        let rebuild = |positions: &[usize], id: &culprit_model::FindingId| {
            let source = crate::ResolvedSnapshot::open(snapshot, &roster, owner).unwrap();
            let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
            let contributions = culprit_check_kit::Contributions::default();
            let scan = inputs.scan(&contributions).unwrap();
            let checks = super::checks::context::CheckContext::new(source, &scan).unwrap();
            crate::analysis::queries::rebuild_plan_insight(&checks, positions, id)
        };
        with_profile(
            snapshot,
            engine.profile(),
            Some(engine),
            Some(plans),
            crate::engines::builtin_analysis_policies(),
            Some(&rebuild),
            |cx| self.apply(cx, findings),
        )
    }
}

#[cfg(test)]
fn query_stopped<'q>(snapshot: &Snapshot, q: &'q QueryStat) -> Option<(f64, &'q str)> {
    let workload = snapshot.workload.as_ref()?;
    evidence::query_stopped(workload, q, complete_workload(workload, &snapshot.sources))
}

#[cfg(test)]
fn query_quiet<'q>(snapshot: &Snapshot, q: &'q QueryStat) -> Option<(f64, &'q str)> {
    let workload = snapshot.workload.as_ref()?;
    evidence::shared_silence(workload, &[q], complete_workload(workload, &snapshot.sources))
}

pub(crate) fn query_is_history(snapshot: &Snapshot, q: &QueryStat) -> bool {
    let workload = snapshot.workload.as_ref();
    evidence::query_is_history(workload, q, workload.is_some_and(|w| complete_workload(w, &snapshot.sources)))
}

#[cfg(test)]
mod merge {
    use super::{Finding, Snapshot, core_snapshot};

    pub(super) struct Absorption(culprit_checks::refine::merge::Absorption<Finding>);

    impl Absorption {
        pub(super) fn decide(s: &Snapshot, findings: &[Finding], into: usize, from: usize) -> Self {
            Self(culprit_checks::refine::merge::Absorption::decide(&core_snapshot(s, None), findings, into, from))
        }

        pub(super) fn apply_state(&self, findings: &mut [Finding]) {
            self.0.apply_state(findings);
        }

        pub(super) fn render(&self, findings: &mut [Finding], note: Option<String>) {
            self.0.render(findings, note);
        }

        pub(super) fn finish(self, findings: &mut Vec<Finding>) -> usize {
            self.0.finish(findings)
        }
    }
}

#[cfg(test)]
mod writes {
    pub(super) use culprit_checks::refine::RefinePolicy::Writes as Rule;
    pub(super) use culprit_checks::refine::writes::Policy;
}

#[cfg(test)]
fn absorb(snapshot: &Snapshot, findings: &mut Vec<Finding>, into: usize, from: usize, note: Option<String>) {
    let decision = merge::Absorption::decide(snapshot, findings, into, from);
    decision.apply_state(findings);
    decision.render(findings, note);
    decision.finish(findings);
}

#[cfg(test)]
mod tests {
    use super::{
        Finding, FindingCause, QueryStat, RefineFixture, Snapshot, SubjectKind, explained_heavy_query, queries,
        query_quiet, stopped_running,
    };
    use crate::analysis::support::{finding, subject};
    use culprit_model::finding::{Category, QueryRef};

    #[test]
    fn a_missing_execution_sample_interrupts_an_observed_pause() {
        let mut snapshot = fixture("mssql-demo.json");
        let workload = snapshot.workload.as_mut().unwrap();
        workload.window_end = Some("2026-03-04T10:00:00Z".into());
        workload.window_hours = Some(72.0);
        let timeline = workload.timeline.as_mut().unwrap();
        timeline.starts = (0..4).map(|h| format!("2026-03-01T{:02}:00:00Z", 10 + h)).collect();
        let mut query = workload.queries[0].clone();
        query.first_seen = Some("2026-03-01T10:00:00Z".into());
        query.last_seen = Some("2026-03-04T07:00:00Z".into());
        query.executions = 10_000.0;
        query.trend.as_mut().unwrap().executions = vec![Some(1.0), None, Some(0.0), Some(1.0)];
        assert!(query_quiet(&snapshot, &query).is_some());
        query.trend.as_mut().unwrap().executions[1] = Some(0.0);
        assert!(query_quiet(&snapshot, &query).is_none());
    }

    fn fixture(name: &str) -> Snapshot {
        let text =
            std::fs::read_to_string(format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).expect("fixture");
        serde_json::from_str(&text).expect("snapshot")
    }

    fn query<'a>(s: &'a mut Snapshot, id: &str) -> &'a mut QueryStat {
        s.workload.as_mut().expect("workload").queries.iter_mut().find(|q| q.id == id).expect("query")
    }

    /// A finding of `check` about the statements `ids`, weighing `share` of database time.
    fn about(check: &str, key: &str, ids: &[&str], share: f64) -> Finding {
        let mut f = finding(check, key, Category::Queries, subject(SubjectKind::Query, key));
        f.impact.db_time_share = Some(share);
        f.queries = ids.iter().map(|id| QueryRef { id: id.to_string(), plan_node: None, note: None }).collect();
        f
    }

    // The fresh MySQL reading: missing-histogram's guess about two statements' estimates (16% of database time, the
    // two together) took away both heavy queries (8.5% and 7.9%), the planted scan with them. A finding explains a
    // heavy query only by the time it measured in that statement.
    #[test]
    fn a_heavy_query_is_explained_only_by_the_time_a_finding_measured_in_it() {
        let s = fixture("mysql-demo.json");
        let w = s.workload.as_ref().unwrap();
        let ids = ["19bd4ff468839ea3", "c7b5ac9bb4bcecfe"];
        let shares: Vec<f64> =
            ids.iter().map(|id| w.query(id).map(|q| w.share_of(q.total_time_ms, q)).unwrap()).collect();
        let (a, b) = (shares[0], shares[1]);
        let heavy = |at: usize| about("heavy-query", ids[at], &ids[at..=at], shares[at]);
        let left = |cause: Finding| {
            let mut findings = vec![heavy(0), heavy(1), cause];
            explained_heavy_query(&s, &mut findings);
            findings.into_iter().filter(|f| f.check == "heavy-query").map(|f| f.id.clone()).collect::<Vec<_>>()
        };
        // A guess at estimates measures no time: both stay.
        assert_eq!(left(about("missing-histogram", "shop.orders", &ids, a + b)).len(), 2);
        assert_eq!(left(about("stale-stats", "shop.orders", &ids, a + b)).len(), 2);
        assert_eq!(left(about("tuning-advice", "create-index:shop.orders(promo_code)", &ids, a + b)).len(), 2);
        // A scan both statements make is each one's time: both go.
        assert!(left(about("filtered-scan", "shop.orders(promo_code)", &ids, a + b)).is_empty());
        // Waits that are a third of their time together are a third of each one's: under half, both stay, though
        // the total passes half of either.
        assert!((a + b) / 3.0 >= a.min(b) * 0.5, "{a} {b}");
        assert_eq!(left(about("hot-rows", "shop.orders", &ids, (a + b) / 3.0)).len(), 2);
        // A native-looking recommendation without matching population evidence cannot explain these runs.
        let mut force = about("tuning-advice", "opaque-force", &ids[..1], a);
        force.facts.recommended_plan =
            Some(culprit_model::finding::FindingPlanRecommendation { plan: "42".into(), cpu_saved_share: None });
        assert_eq!(left(force).len(), 2);
    }

    // Native temporary totals do not establish that a particular sort created a large returned result.
    #[test]
    fn temporary_resource_totals_preserve_the_independent_large_result_finding() {
        let report = {
            let snapshot = fixture("postgres-demo.json");
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let id = "9065391607317686058";
        assert!(report.findings.iter().any(|finding| finding.id.as_str() == format!("big-result:{id}")));
        let observed =
            report.findings.iter().find(|finding| finding.id.as_str() == format!("temp-spill:{id}")).unwrap();
        assert_eq!(observed.actionability, culprit_model::finding::Actionability::Information);
        assert_eq!(observed.facts.cause, None);
        assert!(observed.impact.db_time_share.is_none());
        assert!(observed.fix.as_ref().unwrap().sql.is_none());
    }

    #[test]
    fn an_actual_hash_spill_does_not_absorb_an_independent_large_result_or_invent_a_sort_memory_fix() {
        let mut snapshot = fixture("postgres-demo.json");
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        let id = query.id.clone();
        query.temporary_work = None;
        let plan = query.plan.as_mut().unwrap();
        crate::analysis::plan_fixture::edit(plan, |plan| {
            plan.kind = culprit_model::plan::PlanKind::Actual;
            plan.insights = None;
            plan.root.kind = culprit_model::plan::NodeKind::Join;
            plan.root.op = "Hash Join".into();
            plan.root.children.clear();
            plan.root.warnings = vec![culprit_model::plan::PlanWarning::Spill];
            plan.root.facts = Default::default();
            plan.root.facts.hash_batches = Some(8);
            plan.root.facts.disk_usage_kb = Some(65_536.0);
        });
        let native = crate::analysis::checks::test_kit_run(&crate::analysis::queries::PlanWarningsCheck, &snapshot);
        let warning = native
            .iter()
            .find(|finding| finding.facts.cause == Some(FindingCause::Spill))
            .expect("typed native warning");
        assert_eq!(warning.queries[0].id, id);
        assert!(warning.queries[0].plan_node.is_some());
        let report = {
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(report.findings.iter().any(|finding| finding.id.as_str() == format!("big-result:{id}")));
        let spill = report
            .findings
            .iter()
            .find(|finding| {
                finding.facts.cause == Some(FindingCause::Spill) && finding.queries.iter().any(|query| query.id == id)
            })
            .expect("native hash spill");
        assert!(!spill.summary.contains("returning fewer can keep the sort in memory"));
        assert!(!spill.fix.as_ref().unwrap().summary.contains("the memory is the fix"));
    }

    // The fresh SQL Server reading: plan-regression:244 said to force the fast plan and filtered-scan to create an
    // index, for one statement whose plan began scanning when the index it sought went away.
    #[test]
    fn a_scan_that_came_with_a_plan_change_carries_the_regression() {
        let mut s = fixture("mssql-demo.json");
        let q = query(&mut s, "8");
        q.plan_id = Some("47".into());
        for p in q.plans.iter_mut() {
            p.logical_reads = Some(p.executions * if p.id == "47" { 5_700.0 } else { 3.0 });
        }
        let mut scan = about("filtered-scan", "shop.orders(shipped_at)", &["8"], 0.12);
        scan.queries[0].plan_node = Some(2);
        scan.summary = "One query plans to read every row of shop.orders.".into();
        let mut regression = about("plan-regression", "8", &["8"], 0.12);
        let change = culprit_model::finding::FindingPlanChange { from: "8".into(), to: "47".into() };
        let observed = "Query Store saw this query run with plan 8 at 9.5 ms on average until Oct 11, 10:44 UTC, and with plan 47 at 32 ms since Oct 11, 10:46 UTC (93 runs).";
        regression.facts.plan_change = Some(change.clone());
        regression.facts.plan_timeline = Some(culprit_model::finding::PlanTimelineWording {
            query: "8".into(),
            change,
            single_query: observed.into(),
            named_query: observed.replace("this query", "query 8"),
        });
        regression.summary = format!("{observed} The plan choice changed, typically after a statistics update.");
        regression.metrics.push(culprit_model::Metric::new("Fast plan", 9.5, culprit_model::Unit::Ms));
        let mut findings = vec![regression.clone(), scan.clone()];
        queries::Rule(queries::Policy::ScanRegression).refine_fixture(&s, &mut findings);
        assert_eq!(findings.len(), 1, "{:?}", findings.iter().map(|f| &f.id).collect::<Vec<_>>());
        assert_eq!(
            findings[0].summary,
            "One query plans to read every row of shop.orders. Query Store saw this query run with plan 8 at 9.5 ms on average until Oct 11, 10:44 UTC, and with plan 47 at 32 ms since Oct 11, 10:46 UTC (93 runs). The scan came with the plan change: plan 8 read about 3 pages a run, plan 47 reads about 5.7K."
        );
        assert!(findings[0].metrics.iter().any(|m| m.label == "Fast plan"));
        // A scan the plan doesn't show (SQL Server's index request alone) is another story: the regression stays.
        scan.queries[0].plan_node = None;
        let mut findings = vec![regression, scan];
        queries::Rule(queries::Policy::ScanRegression).refine_fixture(&s, &mut findings);
        assert_eq!(findings.len(), 2);
    }

    // The aptabase-us reading: an insert stopped and another took its place, named only in one finding's fix.
    #[test]
    fn a_stopped_statement_names_what_may_have_replaced_it() {
        let mut s = fixture("postgres-demo.json");
        let gone = query(&mut s, "3432126458605143571");
        gone.text = "INSERT INTO events (customer_id, kind) VALUES ($1, $2) ON CONFLICT DO NOTHING".into();
        gone.plan = None;
        // Quiet for the last four hours of the window: too soon to say it stopped. It stays active and says so.
        gone.last_seen = Some("2026-10-11T08:00:00Z".into());
        let next = query(&mut s, "2885972271926804069");
        next.text =
            "INSERT INTO events (customer_id, kind) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET kind = $2".into();
        next.plan = None;
        let mut findings = vec![about("heavy-query", "3432126458605143571", &["3432126458605143571"], 0.2)];
        stopped_running(&s, &mut findings);
        assert!(!findings[0].inactive);
        assert!(
            findings[0].caveats[0].starts_with("This query hasn't run in the last ")
                && findings[0].caveats[0].ends_with("too short a time to say it stopped."),
            "{:?}",
            findings[0].caveats
        );
        // Quiet since the morning before: a day of silence, so it stopped.
        query(&mut s, "3432126458605143571").last_seen = Some("2026-10-10T08:00:00Z".into());
        let mut findings = vec![about("heavy-query", "3432126458605143571", &["3432126458605143571"], 0.2)];
        stopped_running(&s, &mut findings);
        assert!(findings[0].inactive);
        assert!(
            findings[0].caveats[0].ends_with(
                "Query 2885972271926804069, an insert into events too, still runs and may be what replaced it: check that one."
            ),
            "{:?}",
            findings[0].caveats
        );
        // A read of the same table took no write's place.
        query(&mut s, "2885972271926804069").text = "SELECT kind FROM events WHERE customer_id = $1".into();
        let mut findings = vec![about("heavy-query", "3432126458605143571", &["3432126458605143571"], 0.2)];
        stopped_running(&s, &mut findings);
        assert!(!findings[0].caveats[0].contains("replaced"), "{:?}", findings[0].caveats);
    }
}

#[cfg(test)]
mod tables_tests {
    use super::{QueryStat, Snapshot, SubjectKind, absorb, caveats_repeat_nothing};
    use crate::analysis::support::{finding, subject};
    use culprit_model::Fix;
    use culprit_model::finding::{Category, QueryRef};

    fn fixture(name: &str) -> Snapshot {
        let text =
            std::fs::read_to_string(format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).expect("fixture");
        serde_json::from_str(&text).expect("snapshot")
    }

    #[test]
    fn repeated_caveats_preserve_complete_messages_in_every_script() {
        let s = fixture("postgres-demo.json");
        let mut f = finding("tuning-advice", "x", Category::Indexes, subject(SubjectKind::Table, "app.job_runs"));
        f.summary = "索引有帮助。每次写入都有代价。".into();
        f.fix = Some(Fix { summary: "Rien à créer : ix_a existe déjà.".into(), sql: None, cost: None });
        f.caveats = vec![
            f.summary.clone(),
            f.fix.as_ref().unwrap().summary.clone(),
            "It costs every write. Measure it first.".into(),
            "Quoted, as recorded:\nIt costs every write.".into(),
            "It costs every write. Measure it first.".into(),
        ];
        let mut findings = vec![f];
        caveats_repeat_nothing(&s, &mut findings);
        assert_eq!(
            findings[0].caveats,
            ["It costs every write. Measure it first.", "Quoted, as recorded:\nIt costs every write.",]
        );
    }

    // CX-11: large-rows listed four statements and claimed the share of three: folding log-volume's statement in kept
    // the larger of the two shares. A finding's share counts every statement it lists.
    #[test]
    fn a_finding_that_absorbs_another_counts_every_statement_it_lists() {
        let s = fixture("postgres-demo.json");
        let w = s.workload.as_ref().unwrap();
        let ids: Vec<String> = w.queries.iter().take(3).map(|q| q.id.clone()).collect();
        let share = |of: &[String]| {
            let qs: Vec<&QueryStat> = of.iter().filter_map(|id| w.query(id)).collect();
            culprit_check_kit::workload_finding::query_impact(s.workload.as_ref().unwrap(), &qs).unwrap().share
        };
        let about = |check: &str, of: &[String], share: Option<f64>| {
            let mut f = finding(check, &of.join("+"), Category::Queries, subject(SubjectKind::Table, "public.x"));
            f.impact.db_time_share = share;
            f.queries = of.iter().map(|id| QueryRef { id: id.clone(), plan_node: None, note: None }).collect();
            f
        };
        let (two, one) = (ids[..2].to_vec(), ids[2..].to_vec());
        let mut findings =
            vec![about("large-rows", &two, Some(share(&two))), about("log-volume", &one, Some(share(&one)))];
        absorb(&s, &mut findings, 0, 1, None);
        assert_eq!(findings.len(), 1);
        assert!((findings[0].impact.db_time_share.unwrap() - share(&ids)).abs() < 1e-9, "{:?}", findings[0].impact);
        // A finding with no share of its own counts its statements too once it takes one in.
        let mut findings = vec![about("hot-rows", &two, None), about("lock-time", &one, Some(share(&one)))];
        absorb(&s, &mut findings, 0, 1, None);
        assert!((findings[0].impact.db_time_share.unwrap() - share(&ids)).abs() < 1e-9, "{:?}", findings[0].impact);
        // A share that isn't its statements' (a scan's part of a plan) is kept as the larger of the two.
        let mut findings =
            vec![about("filtered-scan", &two, Some(0.001)), about("log-volume", &one, Some(share(&one)))];
        absorb(&s, &mut findings, 0, 1, None);
        assert_eq!(findings[0].impact.db_time_share, Some(0.001f64.max(share(&one))));
    }
}

#[cfg(test)]
mod prose_tests {
    use super::without_database;

    #[test]
    fn prose_names_lose_the_database() {
        let grammar = culprit_mssql_portable::PROFILE.grammar();
        assert_eq!(
            without_database(
                "CONVERT_IMPLICIT(nvarchar(200),[shop_db].[dbo].[customers].[email],0)",
                "shop_db",
                grammar
            ),
            "CONVERT_IMPLICIT(nvarchar(200),[dbo].[customers].[email],0)"
        );
        assert_eq!(without_database("[other].[dbo].[t]", "shop_db", grammar), "[other].[dbo].[t]");
    }
}

#[cfg(test)]
mod population_tests;

#[cfg(test)]
mod neutrality_tests {
    fn strip_cfg_test(source: &str) -> String {
        let bytes = source.as_bytes();
        let mut out = String::with_capacity(source.len());
        let mut i = 0;
        while i < bytes.len() {
            if source[i..].starts_with("#[cfg(test)]") {
                i += "#[cfg(test)]".len();
                let mut brace_depth = 0usize;
                let mut saw_brace = false;
                while i < bytes.len() {
                    let ch = source[i..].chars().next().unwrap();
                    i += ch.len_utf8();
                    if ch == '{' {
                        brace_depth += 1;
                        saw_brace = true;
                    } else if ch == '}' {
                        brace_depth = brace_depth.saturating_sub(1);
                        if saw_brace && brace_depth == 0 {
                            break;
                        }
                    } else if ch == ';' && !saw_brace {
                        break;
                    }
                }
            } else {
                let ch = source[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }

    #[test]
    fn refine_and_support_production_code_have_zero_engine_identifiers() {
        const FORBIDDEN: &[&str] = &[
            "engine_ids",
            "Postgres",
            "Mysql",
            "Mssql",
            "Yugabyte",
            "Sqlite",
            "ClickHouse",
            "culprit_postgres",
            "culprit_mysql",
            "culprit_mssql",
            "culprit_yugabyte",
            "culprit_sqlite",
            "culprit_clickhouse",
            "SnapshotNative",
        ];
        for (name, source) in [
            ("analysis/refine.rs", include_str!("refine.rs")),
            ("analysis/support/mod.rs", include_str!("support/mod.rs")),
            ("analysis/support/handles.rs", include_str!("support/handles.rs")),
        ] {
            let prod = strip_cfg_test(source);
            for &needle in FORBIDDEN {
                assert!(!prod.contains(needle), "{name} production code must remain engine-neutral, found {needle:?}");
            }
        }
    }
}

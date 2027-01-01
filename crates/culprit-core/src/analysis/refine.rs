//! Core adapter binding `SnapshotDraft` and native proofs to `culprit_checks::refine`.

use crate::{Finding, FindingFacts, QueryStat, SnapshotDraft as Snapshot};
use culprit_check_kit::{
    evidence::{self, complete_workload},
    maintenance::RetentionSlotProof,
};
use culprit_checks::refine::{
    PortableFacts, RefinableFinding, RefineContext, RefineHost, RefineSnapshot, RefineTable, RefinementInputs,
};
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
mod maintenance;
#[cfg(test)]
mod presentation;
#[cfg(test)]
mod queries;
#[cfg(test)]
mod review_tests;

impl PortableFacts for FindingFacts {
    fn portable(&self) -> &culprit_model::finding::FindingFacts {
        &self.base
    }

    fn portable_mut(&mut self) -> &mut culprit_model::finding::FindingFacts {
        &mut self.base
    }

    fn case(&self) -> Option<&culprit_protocol::derived_diagnosis::DerivedCase> {
        self.case.as_deref()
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
    fn table_stat(&self) -> &culprit_model::catalog::TableStat {
        &self.base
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
        snapshot.indexes.iter().map(|index| &index.base),
        &snapshot.columns,
        snapshot.taken_at.as_str(),
        snapshot.workload.as_ref(),
        &snapshot.sources,
    )
    .grown_since(sizes_before)
    .settings(&snapshot.settings)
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

fn lone_slots(snapshot: &Snapshot, engine: &culprit_model::EngineId) -> Vec<RetentionSlotProof> {
    crate::engines::cleanup::CleanupEngine::of(engine).map(|own| (own.lone_slots)(snapshot)).unwrap_or_default()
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
    let owner = engine.map_or_else(|| profile.id.clone(), |access| access.resolved().id());
    let inputs = RefinementInputs {
        retention_slots: lone_slots(snapshot, &owner),
        matched_tuning_population: crate::engines::place::engine_of(&owner)
            .is_some_and(|engine| engine.advice_covers_workload(snapshot)),
    };
    let own = crate::own_policies(&owner);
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
            history: own.waits.history,
            rebuild_plan_insights: rebuild,
            fix_refreshes_statistics: own.sql_lint.fix_refreshes_statistics,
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
mod tests {
    use super::{FindingCause, Snapshot, query_quiet};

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

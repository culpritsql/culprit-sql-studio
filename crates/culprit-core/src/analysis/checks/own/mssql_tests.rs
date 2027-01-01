//! SQL Server's own checks over Core's rows: what they get from a scan, and that a live report, a saved one and the
//! portable run agree.
pub(in crate::analysis::checks) mod compilation_policy;
mod compile_queue;
mod index_waits;
mod memory_grant;
mod memory_queue;
mod storage_capacity;
mod tuning_scope;

pub(in crate::analysis::checks) mod compilation_helpers {
    use culprit_model::{
        Counter, Result,
        coverage::SourceOutcome,
        identity::NativeQueryIdentity,
        plan::{DefinitionPayload, PayloadUnavailable},
        resources::CompilationMemory,
        time::ResetMarker,
        workload::StatementOrigin,
    };
    use culprit_mssql::query_store::compilation::{
        MssqlQueryCompilation,
        report::{CompilationReport, evidence::BoundCompilation},
    };

    pub(crate) fn explain_native(
        observations: &[&crate::Observation],
        source: Option<&SourceOutcome>,
    ) -> Result<CompilationReport> {
        BoundCompilation::without_definitions(None, observations.iter().copied(), source)?
            .qualify(crate::analysis::test_access(&culprit_portable_roster::engine_ids::MSSQL))?
            .explain(None)
    }

    pub(crate) fn observation(count: u64) -> crate::Observation {
        let native = MssqlQueryCompilation {
            query_ids: culprit_protocol::QueryIdGeneration::InTarget,
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            origin: StatementOrigin::Unknown,
            identity: NativeQueryIdentity {
                query_id: "42".into(),
                qualifiers: [
                    ("context_settings_id".into(), "5".into()),
                    ("object_id".into(), "1999".into()),
                    ("query_hash".into(), "0123456789ABCDEF".into()),
                    ("initial_compile_at".into(), "2020-01-01T06:00:00.1533333Z".into()),
                ]
                .into(),
            },
            compilations: Counter::new(count),
            last_compile_at: "2020-01-01T11:59:00.1533333Z".into(),
            average_duration_us: 1500.5,
            timings: Default::default(),
            memory: Some(CompilationMemory {
                average_kb: Some(2048.5),
                last_kb: Some(1024.0),
                maximum_kb: Some(16384.0),
            }),
            seconds_since_first_compile: 21600,
            reset: ResetMarker::Unknown,
        };
        crate::Observation::sample(
            "query compilation fixture",
            native.key().unwrap(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlQueryCompilation(Box::new(native)),
            )),
        )
    }

    pub(crate) fn native(row: &mut crate::Observation) -> &mut MssqlQueryCompilation {
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlQueryCompilation(native),
        )) = &mut row.body
        else {
            panic!("compilation")
        };
        native
    }

    pub(crate) fn measured_recompile() -> crate::Observation {
        let mut row = observation(12);
        let fact = native(&mut row);
        fact.average_duration_us = 1_000_000.0;
        fact.origin = StatementOrigin::Application;
        fact.statement = {
            let engine_id = culprit_portable_roster::engine_ids::MSSQL;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            DefinitionPayload::sql_with_grammar(
                "SELECT id FROM dbo.orders WHERE customer_id = 91234 OPTION (RECOMPILE)",
                owner.grammar(),
            )
        };
        row
    }
}

use super::bound;
use crate::{
    Finding, SnapshotDraft as Snapshot,
    analysis::checks::{context::CheckContext, own_check},
};
use culprit_model::t;
use culprit_mssql::workload_advice::{plan_regression, tuning};

fn plan_regressions(context: &CheckContext<'_>) -> Vec<Finding> {
    own_check(&plan_regression::DECLARATION).diagnose(context).unwrap()
}

fn plan_regression_timeline(snapshot: &Snapshot) -> culprit_model::finding::PlanTimelineWording {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let resolved = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(resolved).unwrap();
    let contributions = inputs.contributions(culprit_check_kit::Contributions::default()).unwrap();
    let scan =
        culprit_checks::open_scan(&roster, inputs.base(), &contributions, crate::engines::builtin_analysis_policies())
            .unwrap();
    let mut findings = plan_regressions(&CheckContext::new(resolved, &scan).unwrap());
    findings.iter_mut().find(|f| f.id == "plan-regression:8").unwrap().facts.plan_timeline.take().unwrap()
}

/// The SQL Server demo's query 8, its plan 8 replaced by a 6.7× slower plan 47, and no timeline.
fn replaced() -> Snapshot {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    let w = s.workload.as_mut().unwrap();
    let q = w.queries.iter_mut().find(|q| q.id == "8").unwrap();
    q.plans = [
        ("8", 200.0, 9.0, "2026-10-11T07:44:00Z", "2026-10-11T10:44:00Z"),
        ("47", 100.0, 60.0, "2026-10-11T10:46:00Z", "2026-10-11T12:13:00Z"),
    ]
    .map(|(id, runs, mean, first, last)| {
        serde_json::from_value(serde_json::json!({
            "id": id, "executions": runs, "total_time_ms": runs * mean, "mean_time_ms": mean,
            "first_seen": first, "last_seen": last, "is_forced": false
        }))
        .unwrap()
    })
    .to_vec();
    q.executions = 300.0;
    q.total_time_ms = 200.0 * 9.0 + 100.0 * 60.0;
    q.mean_time_ms = q.total_time_ms / q.executions;
    q.trend = None;
    w.total_time_ms = w.queries.iter().map(|q| q.total_time_ms).sum();
    s
}

#[test]
fn only_the_engine_that_owns_the_retained_measurement_can_confirm_plan_recovery() {
    let mut report: crate::Report =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.report.json")).unwrap();
    report.snapshot = replaced();
    let workload = report.snapshot.workload.as_mut().unwrap();
    workload.queries.iter_mut().find(|query| query.id == "8").unwrap().plans.truncate(1);
    let baseline = culprit_model::reports::digest::PlanBaseline {
        query: "8".into(),
        mean_ms: 9.0,
        observed_until: "2026-10-11T07:41:00Z".into(),
    };
    let check = plan_regression::ID;
    let problem = |report: &crate::Report| {
        report.finding_absence_problem_with_baseline("plan-regression:8", check, &["8"], Some(&baseline))
    };
    assert_eq!(problem(&report), None, "fresh fast runs establish recovery for this owner");
    for engine in culprit_portable_roster::builtin_roster().engines() {
        report.snapshot.server.engine = engine.id();
        assert_eq!(
            problem(&report).is_none(),
            engine.id() == culprit_portable_roster::engine_ids::MSSQL,
            "unexpected recovery for {:?}",
            engine.id()
        );
    }
}

#[test]
fn ambiguous_tables_are_not_proof_a_regressed_plan_read_a_dropped_table() {
    let mut snapshot = replaced();
    let mut alias = snapshot.tables.iter().find(|t| t.name == "orders").unwrap().clone();
    alias.name = "ORDERS".into();
    snapshot.tables.push(alias);
    let roster = culprit_portable_roster::builtin_roster();
    for _ in 0..2 {
        let resolved = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(resolved).unwrap();
        let slots = inputs.contributions(culprit_check_kit::Contributions::default()).unwrap();
        let scan =
            culprit_checks::open_scan(&roster, inputs.base(), &slots, crate::engines::builtin_analysis_policies())
                .unwrap();
        let findings = plan_regressions(&CheckContext::new(resolved, &scan).unwrap());
        let regression = findings.iter().find(|f| f.id == "plan-regression:8").unwrap();
        assert!(regression.facts.nothing_to_check.is_none());
        snapshot.tables.reverse();
    }
}

// Another finding tells the plan change from its facts: of this query, or naming it among several.
#[test]
fn another_finding_tells_the_plan_change_from_its_facts() {
    let report = {
        let snapshot = replaced();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let f = report.findings.iter().find(|f| f.id == "plan-regression:8").expect("plan 47 replaced plan 8");
    let wording = plan_regression_timeline(&report.snapshot);
    let this = wording.single_query;
    assert!(this.starts_with("Query Store saw this query run with plan 8 at 9 ms"), "{this}");
    assert!(f.summary.contains(&this), "{}", f.summary);
    let named = wording.named_query;
    assert_eq!(named, this.replacen("this query", "query 8", 1));
    let french = culprit_model::i18n::scope("fr", || plan_regression_timeline(&report.snapshot)).named_query;
    assert!(french.starts_with("Query Store a vu la requête 8 s’exécuter avec le plan 8"), "{french}");
}

#[test]
fn a_scan_says_whether_the_server_itself_corrects_plans() {
    use culprit_mssql::workload_advice::{AutomaticTuningOption, TuningAdvice};

    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mut snapshot = replaced();
    let mut observed = |tuning| {
        snapshot.mssql_mut().unwrap().tuning = tuning;
        let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
        let contributions = inputs.contributions(Default::default()).unwrap();
        inputs.scan(&contributions).unwrap().pinning_note()
    };
    let option = |actual: &str| AutomaticTuningOption {
        name: "FORCE_LAST_GOOD_PLAN".into(),
        desired: "ON".into(),
        actual: actual.into(),
        reason: None,
    };
    let tuned = |actual| Some(TuningAdvice { automatic_tuning: vec![option(actual)], ..Default::default() });
    let note = Some(culprit_model::catalog_key!("check.tuning_advice.hand_forcing_note"));
    assert_eq!((observed(None), observed(tuned("OFF"))), (None, None));
    assert_eq!(observed(tuned("ON")), note);
}

#[test]
fn registered_plan_and_tuning_roles_agree_across_live_replay_and_portable_checks() {
    use crate::analysis::Pipeline;
    use crate::analysis::portable::ScanInputs;
    use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
    use crate::synthesis_report::RetainedReportParts;
    use culprit_check_kit::Contributions;
    use culprit_model::finding::{FindingRole, FixActionKind};
    use culprit_mssql::workload_advice::{TuningAdvice, TuningRecommendation};
    use culprit_mssql_portable::reports::tuning::QueryStoreScope;

    let mut snapshot = replaced();
    let recommendation = TuningRecommendation {
        kind: "FORCE_LAST_GOOD_PLAN".into(),
        state: Some("Active".into()),
        query_id: Some("7".into()),
        recommended_plan_id: Some("815".into()),
        estimated_gain: Some(0.73),
        script: Some("EXEC raw_native_plan_script".into()),
        ..Default::default()
    };
    snapshot.mssql_mut().unwrap().tuning = Some(TuningAdvice {
        plan_scope: QueryStoreScope::Local,
        automatic_tuning: vec![culprit_mssql::workload_advice::AutomaticTuningOption {
            name: "FORCE_LAST_GOOD_PLAN".into(),
            desired: "ON".into(),
            actual: "ON".into(),
            reason: None,
        }],
        recommendations: vec![recommendation.clone(), recommendation],
        ..Default::default()
    });
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let engine = roster.require(&snapshot.server.engine).unwrap();
    let engines = culprit_model::CheckEngines::Admitted(&roster);
    let kit_ids = crate::analysis::checks::builtins().map(|slot| slot.info_in(engines).id).collect::<Vec<_>>();
    for id in ["plan-regression", "tuning-advice"] {
        assert_eq!(kit_ids.iter().filter(|registered| registered.as_str() == id).count(), 1);
    }
    let supplied = Contributions::default();
    let pipeline = Pipeline::builtin();
    let live = pipeline.run_with_contributions(snapshot.clone(), &roster, engine, &supplied).unwrap();
    let retained = culprit_protocol::assemble_report::<RetainedReportParts, _>(
        ReportInput { snapshot: snapshot.clone(), roster: &roster, owner: engine, contributions: &supplied },
        |input| pipeline.build(input),
    )
    .unwrap();
    for (id, role) in
        [("plan-regression:8", FindingRole::PlanRegression), ("tuning-advice:force:7", FindingRole::TuningAdvice)]
    {
        let findings = |report: &crate::Report| {
            report
                .findings
                .iter()
                .filter(|finding| finding.id == id)
                .map(|finding| serde_json::to_value(finding).unwrap())
                .collect::<Vec<_>>()
        };
        let shown = findings(&live);
        assert_eq!(shown.len(), 1, "{id}");
        assert_eq!(shown, findings(&retained));
        let finding = live.findings.iter().find(|finding| finding.id == id).unwrap();
        assert_eq!(finding.facts.refine_role, Some(role));
        assert_eq!(finding.facts.fix_kind, Some(FixActionKind::PinPlan));
        assert!(finding.facts.focuses_plan_view);
        let fix = finding.fix.as_ref().unwrap();
        assert!(fix.summary.contains(&t!("check.tuning_advice.hand_forcing_note")));
        assert!(!crate::test_support::granted_fix(&live.snapshot, fix).unwrap().contains("raw_native_plan_script"));
    }
    let live_regression = live.findings.iter().find(|finding| finding.id == "plan-regression:8").unwrap();
    assert_eq!(live_regression.facts.plan_baseline.as_ref().unwrap().mean_ms, 9.0);
    assert!(live_regression.facts.plan_timeline.is_none(), "assembled reports keep only final wording");

    let resolved = crate::ResolvedSnapshot::open(&live.snapshot, &roster, engine).unwrap();
    let inputs = ScanInputs::new(resolved).unwrap();
    let slots = inputs.contributions(supplied).unwrap();
    let scan =
        culprit_checks::open_scan(&roster, inputs.base(), &slots, crate::engines::builtin_analysis_policies()).unwrap();
    let context = CheckContext::new(resolved, &scan).unwrap();
    let own = |declaration: &culprit_check_kit::CheckDecl| {
        let mut checks = bound(&context).unwrap().into_iter();
        checks.find(|check| std::ptr::eq(check.declaration(), declaration)).unwrap()
    };
    let (regression, advice) = (own(&plan_regression::DECLARATION), own(&tuning::DECLARATION));
    let portable = culprit_checks::analyze(&scan, &roster, &[&*regression, &*advice]).unwrap().listed;
    assert_eq!(portable.iter().filter(|f| f.id == "tuning-advice:force:7").count(), 1);
    let owner_facts = &portable.iter().find(|f| f.id == "plan-regression:8").unwrap().facts;
    assert!(owner_facts.plan_change.is_some());
    assert_eq!(owner_facts.plan_baseline, live_regression.facts.plan_baseline);

    let copy = live.snapshot.checked_pair().unwrap();
    let other_scan =
        culprit_checks::open_scan(&roster, copy.base(), &slots, crate::engines::builtin_analysis_policies()).unwrap();
    assert!(culprit_checks::analyze(&other_scan, &roster, &[&*regression]).is_err());
    assert!(culprit_checks::analyze(&other_scan, &roster, &[&*advice]).is_err());
}

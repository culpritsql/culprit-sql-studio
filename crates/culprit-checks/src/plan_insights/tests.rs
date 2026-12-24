//! What a finding keeps of a plan's insight: the step, the table, and how sure the plan makes it.
use super::*;
use culprit_check_kit::{
    engine_policy::{EngineAnalysisPolicy, PlanAnalysisPolicy},
    plan_rule_labels::InsightRule,
    test_support::{FixtureScan, ScanFixture, findings, profile::PROFILE},
};
use culprit_model::{
    PlanRuleId, SqlIdent, catalog_key,
    finding::Finding,
    i18n::ReportText,
    message,
    plan::{InsightArea, PlanAutomaticIndex, PlanIndexHint, PortablePlanRule},
};

const HOUR_A_DAY: f64 = 36_000_000.0;

fn insight(rule: PortablePlanRule, change: impl FnOnce(&mut PlanInsight)) -> PlanInsight {
    let said = || ReportText::from(message!("check.plan_insights.verify.rescan"));
    let mut insight = PlanInsight {
        rule: rule.id(),
        area: InsightArea::Statistics,
        severity: Severity::High,
        impact: 1.0,
        fixed_weight: false,
        nodes: vec![1],
        title: said(),
        detail: said(),
        fix: said(),
        fix_sql: None,
        verify: said(),
        index_hint: None,
        scan_context: None,
    };
    change(&mut insight);
    insight
}

/// `statements` that each read all of `app.orders`, in plans that `change` completes.
fn scans(statements: &[&str], change: impl Fn(&mut PortablePlan)) -> FixtureScan {
    let mut fixture = ScanFixture::healthy().table("orders", |_| ());
    for id in statements {
        fixture = fixture.full_scan(id, "orders", "status = 'open'", |query| {
            query.total_time_ms = HOUR_A_DAY;
            change(query.plan.as_mut().unwrap());
        });
    }
    fixture.admit()
}

fn readings(fixture: &FixtureScan, insight: &PlanInsight) -> Vec<PlanInsightReading> {
    let queries = fixture.base().queries().iter().enumerate();
    queries
        .flat_map(|(position, query)| {
            let told = || vec![(insight.clone(), None)];
            let plan = query.plan.as_ref().unwrap();
            PlanInsightReading::from_plan(fixture.engine(), fixture.policies(), position, plan, told)
        })
        .collect()
}

fn found(fixture: &FixtureScan, insight: &PlanInsight) -> Vec<Finding> {
    findings(fixture, &PlanInsightsDiagnosis::bind(fixture.contributed(readings(fixture, insight))))
}

/// A weight that a rule gives the whole plan points at no step. One that a step earned does, even at the top.
#[test]
fn an_insight_about_the_whole_plan_names_no_step() {
    let fixture = scans(&["q1"], |_| ());
    let step = |insight: PlanInsight| found(&fixture, &insight)[0].queries[0].plan_node;
    assert_eq!(step(insight(PortablePlanRule::Misestimate, |_| ())), Some(1));
    assert_eq!(step(insight(PortablePlanRule::Misestimate, |insight| insight.fixed_weight = true)), None);
    assert_eq!(step(insight(PortablePlanRule::SlowCompile, |_| ())), None);
    assert_eq!(step(insight(PortablePlanRule::SlowCompile, |insight| insight.nodes = vec![2])), Some(2));
}

#[test]
fn a_plan_that_ran_is_surer_than_an_estimate() {
    let told = |change: fn(&mut PortablePlan)| {
        let found = found(&scans(&["q1"], change), &insight(PortablePlanRule::Misestimate, |_| ())).remove(0);
        (found.confidence, !found.caveats.is_empty())
    };
    assert_eq!(told(|_| ()), (Confidence::Medium, true));
    assert_eq!(told(|plan| plan.kind = PlanKind::Actual), (Confidence::High, false));
    // A plan without costs weighed nothing, so there is no estimate to distrust.
    let uncosted = |plan: &mut PortablePlan| {
        (plan.total_cost, plan.root.self_cost, plan.root.subtree_cost) = (0.0, 0.0, 0.0);
    };
    assert_eq!(told(uncosted), (Confidence::Medium, false));
}

#[test]
fn a_problem_that_several_statements_share_is_one_finding() {
    let misestimate = insight(PortablePlanRule::Misestimate, |_| ());
    let one = found(&scans(&["q1"], |_| ()), &misestimate).remove(0);
    let affected = |found: &Finding| found.metrics.iter().any(|metric| metric.is("common.metric.queries_affected"));
    assert_eq!((one.queries.len(), affected(&one)), (1, false));
    let mut both = found(&scans(&["q1", "q2"], |_| ()), &misestimate);
    assert_eq!(both.len(), 1);
    let both = both.remove(0);
    assert_eq!((both.queries.len(), affected(&both)), (2, true));
    assert!(!one.summary.contains("The same problem") && both.summary.contains("in 2 queries"), "{}", both.summary);

    // Two steps of one plan are still one statement.
    let fixture = scans(&["q1"], |_| ());
    let twice = [readings(&fixture, &misestimate), readings(&fixture, &misestimate)].concat();
    let twice = findings(&fixture, &PlanInsightsDiagnosis::bind(fixture.contributed(twice)));
    assert_eq!((twice.len(), twice[0].queries.len()), (1, 1));
}

#[test]
fn a_problem_with_a_table_that_is_gone_has_nothing_to_check() {
    let nothing_left = |area, missing: Option<&'static str>| {
        let fixture = scans(&["q1"], move |plan| {
            plan.root.facts_mut().table_missing = missing.map(Into::into);
        });
        found(&fixture, &insight(PortablePlanRule::Misestimate, |insight| insight.area = area))[0]
            .facts
            .nothing_to_check
    };
    assert_eq!(nothing_left(InsightArea::Index, Some("app.orders")), Some(NothingToCheck::Gone));
    assert_eq!(nothing_left(InsightArea::Index, None), None);
    assert_eq!(nothing_left(InsightArea::Statistics, Some("app.orders")), None);
}

const REQUEST: PlanRuleId = PlanRuleId::from_static("fixture-request");
const BUILT: PlanRuleId = PlanRuleId::from_static("fixture-built");

/// An engine whose plans ask for an index, and that builds one itself where none was there.
fn indexing(fixture: FixtureScan) -> FixtureScan {
    static RULES: PlanAnalysisPolicy = PlanAnalysisPolicy {
        insight_rules: &[
            InsightRule::new(
                REQUEST,
                catalog_key!("insight.scan_filter.rule"),
                InsightRole::Cause(FindingCause::IndexRequest),
            ),
            InsightRule::new(
                BUILT,
                catalog_key!("insight.scan_filter.rule"),
                InsightRole::Cause(FindingCause::AutomaticIndex),
            ),
        ],
        ..PlanAnalysisPolicy::DEFAULT
    };
    static POLICY: EngineAnalysisPolicy =
        EngineAnalysisPolicy { plan: &RULES, ..EngineAnalysisPolicy::default_for(PROFILE.id) };
    fixture.with_policies(AnalysisPolicies::new([&POLICY]).unwrap())
}

/// Two requests for one table are two findings when they ask for different keys. A request that doesn't say in which
/// schema its table is stays with its statement.
#[test]
fn requests_for_a_table_are_told_apart_by_their_keys() {
    let asked = |keys: [&str; 2], schema: bool| {
        let hint = |key: &str| {
            let mut target =
                scans(&["q1"], |_| ()).base().queries()[0].plan.as_ref().unwrap().root.names.relation.clone();
            if !schema {
                target.as_mut().unwrap().schema = None;
            }
            let equality = vec![SqlIdent::new(key).unwrap()];
            PlanIndexHint { target, equality, inequality: Vec::new(), include: Vec::new(), impact_pct: 50.0 }
        };
        let hints = keys.map(hint);
        let fixture = indexing(scans(&["q1", "q2"], |plan| plan.index_hints = hints.to_vec()));
        let asks = hints.iter().zip(fixture.base().queries()).enumerate().map(|(position, (hint, query))| {
            let request = PlanInsight {
                rule: REQUEST,
                index_hint: Some(hint.clone()),
                ..insight(PortablePlanRule::Misestimate, |_| ())
            };
            let plan = query.plan.as_ref().unwrap();
            let told = || vec![(request, None)];
            PlanInsightReading::from_plan(fixture.engine(), fixture.policies(), position, plan, told)
        });
        let asks = asks.flatten().collect();
        findings(&fixture, &PlanInsightsDiagnosis::bind(fixture.contributed(asks))).len()
    };
    assert_eq!(asked(["status", "status"], true), 1);
    assert_eq!(asked(["status", "kind"], true), 2);
    assert_eq!(asked(["status", "status"], false), 2);
}

/// Such an index goes by its table's name alone, unless another schema has a table of that name.
#[test]
fn an_index_the_engine_built_is_named_by_its_table() {
    let named = |schemas: &[&str]| {
        let mut fixture = ScanFixture::healthy().full_scan("q1", "orders", "status = 'open'", |query| {
            query.total_time_ms = HOUR_A_DAY;
            query.plan.as_mut().unwrap().root.facts_mut().automatic_index =
                Some(PlanAutomaticIndex { columns: vec!["status".into()], on_catalog_table: Some(true) });
        });
        for schema in schemas {
            fixture = fixture.table("orders", |table| table.schema = (*schema).into());
        }
        let fixture = indexing(fixture.admit());
        let built = PlanInsight { rule: BUILT, ..insight(PortablePlanRule::Misestimate, |_| ()) };
        found(&fixture, &built).remove(0).id
    };
    let (alone, shared) = (named(&["app"]), named(&["app", "archive"]));
    assert!(alone.ends_with(":orders"), "{alone}");
    assert!(shared.ends_with(":app.orders"), "{shared}");
}

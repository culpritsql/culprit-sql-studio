//! Which of the captured plans the tile counts, and which problem it leads with.
use super::*;
use crate::views::dashboard::tests::Report;
use culprit_check_kit::test_support::{ScanFixture, plan_of, profile::ID, step};
use culprit_model::{
    MissingCapability,
    i18n::ReportText,
    message,
    plan::{InsightArea, NoNativePlanFacts, NodeKind, PlanInsight},
};

fn insight(rule: PortablePlanRule, severity: Severity) -> PlanInsight {
    let said = || ReportText::display_only("Said.");
    PlanInsight {
        rule: rule.id(),
        area: InsightArea::Statistics,
        severity,
        impact: 1.0,
        fixed_weight: false,
        nodes: vec![1],
        title: ReportText::display_only("Title"),
        detail: said(),
        fix: said(),
        fix_sql: None,
        verify: said(),
        index_hint: None,
        scan_context: None,
    }
}

/// Statements with a plan, each with its share of a hundred milliseconds.
fn planned(shares: &[f64]) -> ScanFixture {
    let scan = shares.iter().enumerate().fold(ScanFixture::healthy(), |scan, (at, &share)| {
        scan.query(&format!("q{at}"), "SELECT 1", |query| {
            query.total_time_ms = share;
            query.plan = Some(plan_of(ID, step(NodeKind::Scan, 1.0), "app", "orders"));
        })
    });
    scan.workload(|workload| workload.total_time_ms = 100.0)
}

struct Told {
    tile: Tile,
    total_captured: usize,
}

/// The tile when the statement at each position has these insights.
fn told(scan: ScanFixture, insights: &[&[(PortablePlanRule, Severity)]]) -> Told {
    let report = Report { scan: scan.admit(), findings: Vec::new() };
    let fields = report.scan.base().fields();
    let native = report.scan.native_queries::<NoNativePlanFacts>();
    let workload = fields.workload.clone().map(|all| all.try_map_queries(|at, _| Ok(native[at].clone())).unwrap());
    let queries = report.readings().queries(workload.as_ref(), true);
    let plans = plans(&queries, report.scan.plans(), &[], |query, _| {
        let at: usize = query.id[1..].parse().unwrap();
        let items = insights.get(at).copied().unwrap_or_default();
        let items = items.iter().map(|&(rule, severity)| insight(rule, severity)).collect();
        PlanInsights { items, note: None, scan_context: None }
    });
    Told { tile: plans.tile(&fields.server), total_captured: plans.total_captured() }
}

use PortablePlanRule::{BigSort, ScanFilter, Spill};
use Severity::{High, Low, Medium};

#[test]
fn the_tile_leads_with_the_worst_problem_of_the_plans() {
    let said = |shares: &[f64], insights: &[&[(PortablePlanRule, Severity)]]| {
        let tile = told(planned(shares), insights).tile;
        (tile.status, tile.takeaway)
    };
    let (status, takeaway) = said(&[5.0], &[]);
    assert_eq!(status, TileStatus::Good);
    assert!(takeaway.starts_with("None of the 1 current query plan"), "{takeaway}");
    let (status, takeaway) = said(&[5.0], &[&[(Spill, Low)]]);
    assert_eq!((status, takeaway.as_str()), (TileStatus::Info, "1 plan has suggestions to review."));

    let (_, takeaway) = said(&[5.0, 4.0], &[&[(Spill, High)]]);
    assert!(takeaway.starts_with("One of the 2 current query plans"), "{takeaway}");
    let (_, takeaway) = said(&[5.0, 4.0], &[&[(Spill, High)], &[(BigSort, Medium)]]);
    assert!(takeaway.starts_with("2 of 2 current query plans have something to fix; the costliest"), "{takeaway}");
    let (_, takeaway) = said(&[5.0, 4.0], &[&[(Spill, High)], &[(Spill, High)]]);
    assert!(takeaway.contains("shows up in 2 plans (9% of database time)"), "{takeaway}");
}

/// A high grade needs a look from a hundredth of the database's time, a medium one from a tenth.
#[test]
fn a_problem_needs_a_look_when_its_plans_take_enough_time() {
    let status = |share: f64, severity| told(planned(&[share]), &[&[(Spill, severity)]]).tile.status;
    assert_eq!([status(1.0, High), status(0.9, High)], [TileStatus::Watch, TileStatus::Info]);
    assert_eq!([status(10.0, Medium), status(9.9, Medium)], [TileStatus::Watch, TileStatus::Info]);
}

/// A rule counts once for each plan, and opens the statement that takes the most time.
#[test]
fn a_rule_is_counted_once_in_each_plan() {
    let twice: &[(PortablePlanRule, Severity)] = &[(Spill, High), (Spill, Medium), (ScanFilter, Low)];
    let tile = told(planned(&[2.0, 5.0, 5.0]), &[twice, twice, twice]).tile;
    let [item] = <[TileItem; 1]>::try_from(tile.items).unwrap();
    assert_eq!((item.id.as_str(), item.value.as_deref()), (Spill.id().as_str(), Some("3 plans")));
    assert_eq!((item.query_id.as_deref(), item.status), (Some("q1"), Some(TileStatus::Bad)));
    assert!((item.share.unwrap() - 0.12).abs() < 1e-9);
}

#[test]
fn a_plan_of_a_statement_that_is_history_is_left_out() {
    let once = |ids: &'static [&'static str]| {
        planned(&[5.0, 4.0]).with(move |fields| {
            for query in &mut fields.workload.as_mut().unwrap().queries {
                if ids.contains(&query.id.as_str()) {
                    query.executions = 1.0;
                }
            }
        })
    };
    let detail = |ids| told(once(ids), &[]).tile.detail.unwrap();
    assert_eq!(detail(&[]), "2 current queries have plans.");
    assert_eq!(detail(&["q1"]), "1 current query has a plan. 1 past or one-off query is excluded.");
    let none = told(once(&["q0", "q1"]), &[]);
    assert_eq!((none.total_captured, none.tile.status), (2, TileStatus::Info));
    assert!(none.tile.takeaway.starts_with("2 application queries have plans, all historical"));
}

#[test]
fn a_scan_without_plans_says_why() {
    let missing = |capability| {
        ScanFixture::healthy().query("q0", "SELECT 1", |_| {}).with(|fields| {
            let reason = message!("health.label.whole_server", label = "No right to read them").into();
            fields.server.missing = vec![MissingCapability { capability, reason, fix: None, action: None }];
        })
    };
    let said = |capability| {
        let told = told(missing(capability), &[]);
        assert_eq!((told.total_captured, told.tile.status), (0, TileStatus::Unavailable));
        told.tile.takeaway
    };
    assert!(said(Capability::GenericPlans).contains("No right to read them"));
    assert_eq!(said(Capability::IndexUsage), "No plans were captured in this scan.");
    let unmeasured = told(ScanFixture::healthy().with(|fields| fields.workload = None), &[]);
    assert_eq!(unmeasured.tile.status, TileStatus::Unavailable);
    assert_ne!(unmeasured.tile.takeaway, "No plans were captured in this scan.");
}

#[test]
fn an_owner_names_its_own_rules() {
    let own: &[RuleLabel] = &[(ScanFilter.id(), catalog_key!("view.dashboard.plans.rule.spill"))];
    let spill = short_rule(Spill.id().as_str(), &[], LabelPosition::Inline);
    assert_eq!(short_rule(ScanFilter.id().as_str(), own, LabelPosition::Inline), spill);
    assert_ne!(short_rule(ScanFilter.id().as_str(), &[], LabelPosition::Inline), spill);
    assert_eq!(short_rule("someone-elses-rule", own, LabelPosition::Inline), "someone-elses-rule");
}

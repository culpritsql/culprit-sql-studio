use super::*;
use culprit_check_kit::test_support::{
    ScanFixture, plan_of,
    profile::{ID, PROFILE},
    step,
};
use culprit_model::{Profile, plan::PortablePlan, profile::PlanProfile, workload::QueryStat};

/// An engine whose plan does real work from a cost of 1.
static WEIGHS_PLANS: Profile =
    Profile { plan: &PlanProfile { plan_work_threshold: |_| Some(1.0), ..*PROFILE.plan }, ..PROFILE };

/// An exchange (10) over a scan (1) and a seek (2), at these costs.
fn plan(exchange: f64, scan: f64, seek: f64) -> PortablePlan {
    let node = |kind, id, cost| {
        let mut node = step(kind, 1.0);
        (node.id, node.self_cost, node.subtree_cost) = (id, cost, cost);
        node
    };
    let mut root = node(NodeKind::Parallelism, 10, exchange);
    root.children = vec![node(NodeKind::Scan, 1, scan), node(NodeKind::Seek, 2, seek)];
    root.subtree_cost = exchange + scan + seek;
    let mut plan = plan_of(ID, root, "app", "orders");
    plan.total_cost = exchange + scan + seek;
    plan
}

fn opened<R>(plan: &PortablePlan, read: impl FnOnce(PlanInput<'_>, &QueryStat) -> R) -> R {
    let scan = ScanFixture::of(&WEIGHS_PLANS).query("q", "SELECT id FROM app.orders", |_| {}).admit();
    let input = PlanInput::for_policy(plan, scan.engine().plan_policy()).unwrap();
    read(input, &scan.base().fields().workload.as_ref().unwrap().queries[0])
}

/// The costliest step is the one that works on the data: an exchange that costs more is said, never named.
#[test]
fn a_plan_line_says_how_the_step_ranks() {
    let line = |plan: PortablePlan, id: u32| {
        opened(&plan, |input, _| {
            let node = input.wire().nodes().into_iter().find(|node| node.id == id).unwrap();
            let mut out = String::new();
            plan_line(&mut out, PlanStep { input, node, no_share_reason: None });
            let ranks = [
                t!("view.brief.plan.most_expensive_data"),
                t!("view.brief.plan.most_expensive"),
                t!("view.brief.plan.about"),
            ];
            ranks.iter().position(|rank| out.contains(rank.as_str())).unwrap_or_else(|| panic!("{out}"))
        })
    };
    let [of_the_data, of_all, about] = [0, 1, 2];
    assert_eq!(line(plan(10.0, 60.0, 30.0), 1), of_all);
    assert_eq!(line(plan(60.0, 30.0, 10.0), 1), of_the_data);
    assert_eq!(line(plan(30.0, 30.0, 10.0), 1), of_all, "the exchange costs as much, not more");
    assert_eq!(line(plan(10.0, 60.0, 30.0), 2), about);
    assert_eq!(line(plan(60.0, 30.0, 10.0), 2), about);
}

/// A plan without costs has no share to explain, and a finding that already said why isn't repeated.
#[test]
fn a_missing_share_is_explained_once() {
    use crate::refine::test_support;
    use culprit_model::finding::{Category, SubjectKind};
    let explained = |plan: &PortablePlan, said| {
        opened(plan, |input, query| {
            let subject = test_support::subject(SubjectKind::Query, "q");
            let mut finding = test_support::finding("heavy-query", "q", Category::Queries, subject);
            finding.facts.uncosted_plan_explained = said;
            let reference = QueryRef { id: "q".into(), plan_node: Some(1), note: None };
            let why = |_: PlanInput<'_>, _: &QueryStat, _: &PlanNode| Some("why".into());
            PlanStep::select(&finding, &reference, query, input, &why).unwrap().no_share_reason.is_some()
        })
    };
    let weighed = plan(10.0, 60.0, 30.0);
    assert!(explained(&weighed, None));
    assert!(explained(&weighed, Some(false)));
    assert!(!explained(&weighed, Some(true)));
    assert!(!explained(&plan(0.0, 0.0, 0.0), None));
}

/// A finding shows the step it names. One about the plan as a whole shows the step that does the work.
#[test]
fn a_finding_shows_the_step_it_names_or_the_one_that_works() {
    use crate::refine::test_support;
    use culprit_model::finding::{Category, SubjectKind};
    let shown = |focuses: bool, named: Option<u32>| {
        let subject = test_support::subject(SubjectKind::Query, "q");
        let mut finding = test_support::finding("heavy-query", "q", Category::Queries, subject);
        finding.facts.focuses_plan_view = focuses;
        let query = QueryRef { id: "q".into(), plan_node: named, note: None };
        opened(&plan(10.0, 60.0, 30.0), |input, _| finding_step_with(&finding, &query, input).map(|node| node.id))
    };
    assert_eq!(shown(true, Some(2)), Some(2));
    assert_eq!(shown(true, Some(9)), Some(1), "the plan has no such step");
    assert_eq!(shown(true, None), Some(1));
    assert_eq!((shown(false, None), shown(false, Some(9))), (None, None));
}

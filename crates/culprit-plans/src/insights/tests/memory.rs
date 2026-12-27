use super::*;
use crate::{ScenarioKind, plan_diff::diff_for_admitted_pair};

fn grant(kb: f64) -> PlanFacts {
    PlanFacts { memory_granted_kb: Some(kb), ..Default::default() }
}

fn request(kb: f64) -> PlanFacts {
    PlanFacts { memory_desired_kb: Some(kb), ..Default::default() }
}

fn memory_title(before: PlanFacts, after: PlanFacts) -> Option<String> {
    let plans = [before, after].map(|facts| {
        let kind = if facts.memory_granted_kb.is_some() { PlanKind::Actual } else { PlanKind::Estimated };
        Plan { facts, ..plan_of(kind, reads(1, "orders", 1.0, 1.0, 1.0)) }
    });
    let [a, b] = plans.each_ref().map(|plan| PlanInput::for_policy(plan, crate::redact::test_plan_policy()).unwrap());
    let diff = diff_for_admitted_pair(a, "Cached", b, "Fresh", Default::default());
    let mut memory = diff.scenarios.into_iter().filter(|s| s.kind == ScenarioKind::Memory);
    let title = memory.next().map(|s| s.title);
    assert!(memory.next().is_none());
    title
}

#[test]
fn memory_needs_both_a_material_size_and_a_fourfold_change() {
    for amount in [grant, request] {
        assert_eq!(memory_title(amount(10_239.0), amount(1_000.0)), None);
        assert_eq!(memory_title(amount(10_240.0), amount(2_561.0)), None);
        let before = memory_title(amount(10_240.0), amount(2_560.0)).unwrap();
        let after = memory_title(amount(2_560.0), amount(10_240.0)).unwrap();
        assert!(before.starts_with("Cached reserves"), "{before}");
        assert!(after.starts_with("Fresh reserves"), "{after}");
    }
}

#[test]
fn a_grant_is_never_ranked_against_an_estimate() {
    let title = memory_title(request(10_240.0), grant(1_024.0)).unwrap();
    assert!(title.starts_with("Fresh shows") && title.contains("Cached only says"), "{title}");
}

#[test]
fn a_partial_request_explains_why_a_nonzero_amount_cannot_be_compared() {
    let partial = PlanFacts { memory_desired_is_partial: true, ..request(512.0) };
    for amount in [grant, request] {
        assert_eq!(memory_title(partial.clone(), amount(0.0)), None);
        assert_eq!(memory_title(amount(0.0), partial.clone()), None);
        let before = memory_title(partial.clone(), amount(1_024.0)).unwrap();
        let after = memory_title(amount(1_024.0), partial.clone()).unwrap();
        assert!(before.starts_with("Cached doesn't say all"), "{before}");
        assert!(after.starts_with("Fresh doesn't say all"), "{after}");
    }
    assert_eq!(memory_title(partial.clone(), partial), None);
}

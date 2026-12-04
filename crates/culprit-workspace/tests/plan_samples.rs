use std::collections::{BTreeMap, BTreeSet};

use culprit_core::engines::PlanView;
use culprit_plans::{CompareCatalogs, plan_diff_for_views};

#[path = "../examples/support/plan_samples.rs"]
pub(crate) mod captured;

#[test]
fn every_product_has_a_parseable_comparison_from_its_native_parser() {
    let roster = culprit_portable_roster::builtin_roster();
    let expected: BTreeMap<_, _> = roster
        .engines()
        .flat_map(|owner| owner.spec().products().iter().map(move |product| (product.id, owner.id())))
        .collect();
    let mut seen = BTreeSet::new();
    for sample in captured::samples() {
        let wire_product = serde_json::to_value(&sample.product).unwrap();
        let product_id = wire_product.as_str().unwrap();
        assert!(seen.insert(product_id.to_owned()), "Duplicate sample: {:?}", sample.product);
        for (name, plan) in sample.names.iter().zip(&sample.plans) {
            assert!(!name.trim().is_empty());
            assert_eq!(Some(&plan.engine), expected.get(product_id), "{:?}", sample.product);
        }
        let before = PlanView::resolve(&sample.plans[0], &roster).unwrap();
        let after = PlanView::resolve(&sample.plans[1], &roster).unwrap();
        let comparison = culprit_workspace::plan_io::compare(
            (before.wire(), &sample.names[0]),
            (after.wire(), &sample.names[1]),
            CompareCatalogs::default(),
            &roster,
        )
        .unwrap();
        assert!(!comparison.changes.is_empty(), "{:?} needs distinct plans", sample.product);
    }
    assert_eq!(
        seen,
        expected.into_keys().map(str::to_owned).collect(),
        "Add captured samples for every product in Profile::products"
    );
}

#[test]
fn bundled_samples_match_the_captured_native_plans_and_current_analysis() {
    // Compare the generator's serialized output directly: round-tripping computed floats through a second
    // deserialization can change their last bit even when the generated artifact is current.
    let fresh = serde_json::to_string(&serde_json::to_value(captured::samples()).unwrap()).unwrap();
    assert!(
        fresh == include_str!("../../../fixtures/plan-samples.json"),
        "Refresh plan samples with dev/refresh-demo.py"
    );
}

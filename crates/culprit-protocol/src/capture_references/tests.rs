use super::CaptureReferences;
use crate::ActivityReferenceCoverage;
use culprit_model::{
    NativeIdentity, StateSourceCoverage,
    identity::{NativePlanIdentity, NativeQueryIdentity},
    plan::digest,
    runtime_measurement::{NativeDefinitionReference, NativeMeasurementKey, StatementReferences},
};

fn plan(query: &str) -> NativePlanIdentity {
    NativePlanIdentity {
        plan_id: "plan-1".into(),
        query: NativeQueryIdentity { query_id: query.into(), qualifiers: Default::default() },
        qualifiers: Default::default(),
    }
}

fn measurement(plan: &NativePlanIdentity) -> NativeMeasurementKey {
    NativeMeasurementKey {
        native: NativeIdentity::new("interval-1"),
        references: StatementReferences {
            query: Some(NativeDefinitionReference {
                native: plan.query.native(),
                definition_id: Some(digest(plan.query.query_id.as_bytes())),
            }),
            plan: Some(NativeDefinitionReference {
                native: plan.native(),
                definition_id: Some(digest(plan.plan_id.as_bytes())),
            }),
        },
        cohort: None,
    }
}

#[test]
fn page_validation_rejects_changed_definition_and_plan_links_without_changing_earlier_pages() {
    let first = measurement(&plan("one"));
    let other_query = measurement(&plan("two"));
    let mut changed_plan = first.clone();
    changed_plan.references.plan.as_mut().unwrap().definition_id = None;
    let mut references = CaptureReferences::default();
    for conflict in [&other_query, &changed_plan] {
        assert!(!references.accepts_page([&first, conflict]));
        assert!(references.accepts_page([conflict]));
    }
    references.record_measurement(&first);
    assert!(!references.accepts_page([&other_query]));
    assert!(!references.accepts_page([&changed_plan]));
    assert!(references.accepts_page([&first]));
}

#[test]
fn a_claimed_plan_must_resolve_through_its_original_query_and_both_definitions() {
    let identity = plan("one");
    let mut references = CaptureReferences::default();
    references.record_measurement(&measurement(&identity));
    let query_id = digest(identity.query.query_id.as_bytes());
    let plan_id = digest(identity.plan_id.as_bytes());
    references.record_query(&query_id, &identity.query);
    let dangling = references.coverage(true, None, None);
    assert!(!dangling.integrity_complete && !dangling.complete);
    assert_eq!(dangling.queries.resolved, 1);
    assert_eq!(dangling.plans.unresolved, 1);
    references.record_plan(&plan_id, &plan("two"), Some(&query_id));
    assert!(!references.coverage(true, None, None).integrity_complete);
    references.record_plan(&plan_id, &identity, Some(&query_id));
    let complete = references.coverage(true, None, None);
    assert!(complete.integrity_complete && complete.complete && complete.is_valid());
    assert_eq!(complete.plans.resolved, 1);
    assert!(!references.coverage(false, None, None).integrity_complete);
}

#[test]
fn unknown_references_remain_unresolved_but_incomplete_membership_breaks_integrity() {
    let mut references = CaptureReferences::default();
    let mut unidentified = measurement(&plan("one"));
    unidentified.references = StatementReferences::default();
    references.record_measurement(&unidentified);
    references.record_measurement(&unidentified);
    let mut unresolved = measurement(&plan("two"));
    unresolved.references.query.as_mut().unwrap().definition_id = None;
    unresolved.references.plan.as_mut().unwrap().definition_id = None;
    references.record_measurement(&unresolved);
    let coverage = references.coverage(true, None, None);
    assert!(coverage.integrity_complete && !coverage.complete && coverage.is_valid());
    assert_eq!(coverage.queries.unresolved, 2);
    assert_eq!(coverage.plans.unresolved, 1);
    let sources = [StateSourceCoverage::collected("state".into(), 1)];
    assert!(!references.coverage(true, Some(&sources), None).integrity_complete);
    references.record_state_row("state");
    assert!(references.coverage(true, Some(&sources), None).integrity_complete);
    let activity = ActivityReferenceCoverage { observations: 0, complete: false };
    assert!(!references.coverage(true, Some(&sources), Some(activity)).integrity_complete);
}

//! What a cached plan says it lacks, and what of it is never shown.
use super::*;
use crate::tests::plan_registrations;
use culprit_check_kit::test_support::{ScanFixture, plan_of, profile::ID, step};
use culprit_model::plan::{
    NoNativePlanFacts, NodeKind, PortablePlan,
    facts::{RelationalInput, RelationalInputProvenance},
};

type Entry = CachedPlanEntry<(), PlanWire<NoNativePlanFacts>>;

fn definition(source: &str, key: &str) -> ObjectDefinitionRecord<()> {
    ObjectDefinitionRecord { source: source.into(), key: key.into(), version: "1".into(), fact: () }
}

fn plan(kind: PlanKind) -> PortablePlan {
    let mut plan = plan_of(ID, step(NodeKind::Scan, 1.0), "app", "orders");
    (plan.kind, plan.raw, plan.statement) = (kind, Some("<plan/>".into()), Some("SELECT 7".into()));
    plan
}

fn kept() -> DefinitionPayload {
    DefinitionPayload::from_redacted_text("kept".into())
}

const LOST: DefinitionPayload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };

fn presentation<R>(read: impl FnOnce(Presentation<'_, NoNativePlanFacts, EngineId>) -> Result<R>) -> R {
    let engine = ScanFixture::healthy().admit().engine();
    let registrations = plan_registrations(engine, None);
    let scope = PlanScope { registrations: &registrations, admission: None };
    read(Presentation { policy: engine.plan_policy(), scope }).unwrap()
}

/// The entry of a statement whose payload an engine's reader turned into this plan.
fn read(statement: &DefinitionPayload, payload: &DefinitionPayload, plan: Option<PortablePlan>) -> Entry {
    presentation(|view| {
        view.statement(&definition("cache", "a"), (), statement, (CachedPlanPayload::EstimatedPlan, payload), || {
            plan.map(PlanWire::new).transpose().map_err(Into::into)
        })
    })
}

fn limits(entry: &Entry) -> Vec<CachedPlanLimit> {
    entry.limitations.iter().map(|limit| limit.reason).collect()
}

use CachedPlanLimit::{
    MissingActualMeasurements, MissingCurrentPrerequisites, PayloadUnavailable as NoPayload, UnknownRelationalInput,
    UnsupportedDefinition, UnusablePlan,
};

#[test]
fn a_plan_that_was_never_measured_says_so() {
    let estimated = read(&kept(), &kept(), Some(plan(PlanKind::Estimated)));
    assert_eq!(limits(&estimated), [MissingActualMeasurements, MissingCurrentPrerequisites]);
    let actual = read(&kept(), &kept(), Some(plan(PlanKind::Actual)));
    assert_eq!(limits(&actual), [MissingCurrentPrerequisites]);

    let shown = actual.plan.unwrap();
    assert!(shown.raw.is_none() && shown.statement.is_none() && shown.view.is_some());
    assert!(shown.facts().constants_redacted);
    assert_eq!(shown.insights.as_ref().unwrap().scan_context, Some(false));
}

/// What a step reads from is known only when the engine itself said so.
#[test]
fn an_input_nobody_identified_is_named_as_a_limit() {
    let told = |provenance| {
        let mut plan = plan(PlanKind::Actual);
        plan.root.facts_mut().relational_input =
            Some(RelationalInput { kind: RelationalInputKind::TemporaryTable, provenance });
        limits(&read(&kept(), &kept(), Some(plan)))
    };
    assert_eq!(told(RelationalInputProvenance::NativePlan), [MissingCurrentPrerequisites]);
    assert_eq!(told(RelationalInputProvenance::Unresolved), [UnknownRelationalInput, MissingCurrentPrerequisites]);
}

#[test]
fn a_missing_payload_differs_from_one_nobody_can_read() {
    let lost = |payload| NoPayload { payload, reason: PayloadUnavailable::Missing };
    let without = read(&LOST, &LOST, Some(plan(PlanKind::Actual)));
    assert_eq!(limits(&without), [lost(CachedPlanPayload::Statement), lost(CachedPlanPayload::EstimatedPlan)]);
    assert!(without.plan.is_none());
    let unread = read(&kept(), &kept(), None);
    assert_eq!(limits(&unread), [UnusablePlan]);

    let unsupported = presentation(|view| view.unsupported::<()>(&definition("cache", "a")));
    assert_eq!(limits(&unsupported), [UnsupportedDefinition]);

    // The same payload missing twice is one limit.
    let twice = presentation(|view| {
        view.statement(&definition("cache", "a"), (), &LOST, (CachedPlanPayload::Statement, &LOST), || Ok(None))
    });
    assert_eq!(limits(&twice), [lost(CachedPlanPayload::Statement)]);
}

#[test]
fn a_report_lists_its_plans_by_source_and_definition() {
    let entries = [("b", "1"), ("a", "2"), ("a", "1")]
        .map(|(source, key)| entry::<(), PlanWire<NoNativePlanFacts>>(&definition(source, key), None));
    let report = report(Vec::new(), entries.into());
    let order: Vec<_> =
        report.entries.iter().map(|entry| (entry.source.as_str(), entry.definition_key.as_str())).collect();
    assert_eq!(order, [("a", "1"), ("a", "2"), ("b", "1")]);
}

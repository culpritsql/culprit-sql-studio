use std::cell::Cell;

use serde::{Deserialize, Serialize};

use super::*;
use crate::{EngineRefusal, PlanNodeNames, Properties, plan::NoNativePlanFacts};

static OWNER: EngineId = EngineId::from_static("test-engine");
const OTHER: EngineId = EngineId::from_static("excluded-engine");
type TestPlan = PlanWire<NoNativePlanFacts>;

fn fixture(depth: usize) -> PortablePlan {
    let mut root = PlanNode {
        id: 1,
        names: PlanNodeNames::default(),
        op: "Scan".into(),
        kind: NodeKind::Scan,
        detail: None,
        object: None,
        index: None,
        seek_predicate: None,
        predicate: None,
        est_rows: 1.0,
        est_executions: 1.0,
        act_rows: None,
        act_executions: None,
        rows_read: None,
        table_rows: None,
        subtree_cost: 0.0,
        self_cost: 0.0,
        act_time_ms: None,
        runtime: None,
        warnings: Vec::new(),
        props: Properties::new(),
        facts: Default::default(),
        children: Vec::new(),
    };
    let leaf = root.clone();
    for id in 2..=depth as u32 {
        let parent = PlanNode { id, ..leaf.clone() };
        root = PlanNode { children: vec![root], ..parent };
    }
    PortablePlan {
        engine: OWNER.clone(),
        kind: PlanKind::Estimated,
        statement: None,
        total_cost: 0.0,
        root,
        warnings: Vec::new(),
        index_hints: Vec::new(),
        props: Properties::new(),
        facts: Default::default(),
        raw: None,
        insights: None,
        view: None,
    }
}

struct Admission(Cell<usize>);

impl PlanAdmission for Admission {
    fn admit(&self, id: &EngineId) -> ResolveResult<()> {
        self.0.set(self.0.get() + 1);
        if id == &OWNER { Ok(()) } else { Err(EngineRefusal::UnknownEngine { tag: id.as_str().into() }) }
    }
}

#[test]
fn saved_preflight_and_decode_allow_an_operator_past_the_import_budget() {
    let admission = Admission(Cell::new(0));
    let plan = TestPlan::new(fixture(57)).unwrap();
    let bytes = serde_json::to_vec(&plan).unwrap();
    assert!(WireShape::new(&bytes, WireDepth::Import).is_err());
    assert_eq!(admission.0.get(), 0);
    assert!(WireShape::new(&bytes, WireDepth::Saved).is_ok());
    TestPlan::preflight_wire(&bytes, &admission, Some(&OWNER)).unwrap();
    assert_eq!(TestPlan::decode_wire(&bytes, &admission, Some(&OWNER)).unwrap().depth(), 57);
    assert_eq!(admission.0.get(), 2);
}

#[test]
fn saved_preflight_has_exactly_the_remaining_nominal_operator_budget() {
    for (depth, accepted) in [(126, true), (127, true), (128, false)] {
        let plan = TestPlan::new(fixture(depth)).unwrap();
        let bytes = with_plan_decode_stack(|| serde_json::to_vec(&plan)).unwrap();
        assert_eq!(WireShape::new(&bytes, WireDepth::Saved).is_ok(), accepted, "depth {depth}");
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Claims;

impl EngineOwners<EngineId> for Claims {
    fn visit_engine_owners(&self, _: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        Ok(())
    }
}

impl NativePlanFacts for Claims {
    fn owner(&self) -> &'static EngineId {
        &OWNER
    }
    fn is_empty(&self) -> bool {
        false
    }
    fn validate(&self, _: &PortablePlan) -> Result<()> {
        Ok(())
    }
    fn rekey_nodes(&mut self, _: &BTreeMap<u32, u32>) -> Result<()> {
        Ok(())
    }
    fn redact(&mut self, _: &PortablePlan, _: &PlanPolicy) -> Result<()> {
        Ok(())
    }

    fn validate_portable(plan: &PortablePlan) -> Result<()> {
        if plan.total_cost.is_sign_negative() { Err(invalid_plan()) } else { Ok(()) }
    }

    fn claim_portable_owners(plan: &PortablePlan, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        if plan.statement.is_some() {
            visitor.claim(&OTHER)?;
        }
        Ok(())
    }
}

#[test]
fn validation_and_owner_hooks_run_with_no_companion() {
    let mut invalid = fixture(1);
    invalid.total_cost = -1.0;
    assert!(PlanWire::<Claims>::new(invalid.clone()).is_err());
    let old_wire = serde_json::to_vec(&TestPlan::new(invalid).unwrap()).unwrap();
    assert!(serde_json::from_slice::<PlanWire<Claims>>(&old_wire).is_err());

    let mut plan = PlanWire::<Claims>::new(fixture(1)).unwrap();
    assert!(
        plan.edit_portable(|plan| {
            plan.total_cost = -1.0;
            Ok(())
        })
        .is_err()
    );
    assert_eq!(plan.total_cost, 0.0);

    plan.edit_portable(|plan| {
        plan.statement = Some("select 1".into());
        Ok(())
    })
    .unwrap();
    let bytes = serde_json::to_vec(&plan).unwrap();
    let admission = Admission(Cell::new(0));
    let refusal = PlanWire::<Claims>::decode_wire(&bytes, &admission, Some(&OWNER)).unwrap_err();
    assert_eq!(refusal.hint.as_deref(), Some(OTHER.as_str()));
    assert_eq!(admission.0.get(), 2);
}

#[test]
fn wire_encoders_round_trip_a_saved_plan_without_using_the_import_depth_limit() {
    let plan = TestPlan::new(fixture(MAX_PLAN_DEPTH + 1)).unwrap();
    let encoded = plan.encode_wire().unwrap();
    let pretty = plan.encode_wire_pretty().unwrap();
    let admission = Admission(Cell::new(0));
    for input in [&encoded, &pretty.into_bytes()] {
        let decoded = TestPlan::decode_wire(input, &admission, Some(&OWNER)).unwrap();
        assert_eq!(decoded.encode_wire().unwrap(), encoded);
    }
    assert_eq!(admission.0.get(), 2);
}

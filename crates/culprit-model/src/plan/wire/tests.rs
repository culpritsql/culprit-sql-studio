mod origin;

use std::cell::Cell;

use serde::{Deserialize, Serialize};

use super::*;
use crate::{EngineRefusal, PlanNodeNames, Properties, plan::NoNativePlanFacts};

static OWNER: EngineId = EngineId::from_static("test-engine");
const OTHER: EngineId = EngineId::from_static("excluded-engine");
type TestPlan = PlanWire<NoNativePlanFacts>;

pub(in crate::plan) fn fixture(depth: usize) -> PortablePlan {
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

#[test]
fn an_operator_has_run_only_with_its_rows_and_a_whole_number_of_runs() {
    let node = fixture(1).root;
    let has_run = |act_rows, act_executions| PlanNode { act_rows, act_executions, ..node.clone() }.has_run();
    assert!(has_run(Some(0.0), Some(1.0)) && has_run(Some(0.99), Some(3.0)));
    for (rows, runs) in [
        (None, Some(1.0)),
        (Some(-1.0), Some(1.0)),
        (Some(f64::INFINITY), Some(1.0)),
        (Some(7.0), None),
        (Some(7.0), Some(0.0)),
        (Some(7.0), Some(1.5)),
        (Some(7.0), Some(f64::NAN)),
    ] {
        assert!(!has_run(rows, runs), "{rows:?} rows in {runs:?} runs");
    }
}

struct Admission(Cell<usize>);

impl PlanAdmission for Admission {
    fn admit(&self, id: &EngineId) -> ResolveResult<()> {
        self.0.set(self.0.get() + 1);
        if id == &OWNER { Ok(()) } else { Err(EngineRefusal::UnknownEngine { tag: id.as_str().into() }) }
    }
}

fn caller_input_with(field: &str, body: &str) -> String {
    let mut json = serde_json::to_string(&TestPlan::new(fixture(1)).unwrap()).unwrap();
    assert_eq!(json.pop(), Some('}'));
    json.push_str(&format!(r#","{field}":"#));
    json.push_str(body);
    json.push('}');
    json
}

#[test]
fn the_same_plan_keeps_saved_insights_and_discards_viewer_presentation() {
    let saved = caller_input_with("insights", r#"{"items":[],"note":"saved reason","scan_context":true}"#);
    let read = serde_json::from_str::<TestPlan>(&saved).unwrap();
    let insights = read.insights.as_ref().unwrap();
    assert_eq!(insights.note.as_deref(), Some("saved reason"));
    assert_eq!(insights.scan_context, Some(true));

    let returned = serde_json::from_str::<PlanInputWire<NoNativePlanFacts>>(&saved).unwrap().into_plan();
    assert!(returned.insights.is_none() && returned.view.is_none());
    assert_eq!(returned.root.id, read.root.id);

    let invalid = caller_input_with("insights", r#"{"items":"not a list"}"#);
    assert!(serde_json::from_str::<TestPlan>(&invalid).is_err());
    let from_viewer = serde_json::from_str::<PlanInputWire<NoNativePlanFacts>>(&invalid).unwrap().into_plan();
    assert!(from_viewer.insights.is_none());
}

#[test]
fn a_saved_document_accepts_extensions_but_requires_unique_named_fields() {
    let saved = caller_input_with("future_extension", r#"{"level":3}"#);
    let plan = serde_json::from_str::<TestPlan>(&saved).unwrap();
    assert_eq!(plan.engine_id(), &OWNER);
    assert!(serde_json::from_str::<PlanInputWire<NoNativePlanFacts>>(&saved).is_err());

    for (field, body) in [("plan_version", "1"), ("engine", r#""test-engine""#), ("native", "null")] {
        assert!(serde_json::from_str::<TestPlan>(&caller_input_with(field, body)).is_err(), "{field}");
    }
    let positional = serde_json::json!([
        PLAN_WIRE_VERSION,
        OWNER,
        plan.kind,
        null,
        plan.total_cost,
        plan.root,
        [],
        [],
        {},
        plan.facts,
        null,
        null,
        null
    ]);
    assert!(serde_json::from_value::<TestPlan>(positional).is_err());
}

#[test]
fn returned_plan_skips_display_fields_and_refuses_undeclared_and_duplicate_fields() {
    type Input = PlanInputWire<NoNativePlanFacts>;
    for field in ["insights", "view"] {
        let json = caller_input_with(field, r#"{"fix_sql":"UNTRUSTED_LABEL"}"#);
        let plan = serde_json::from_str::<Input>(&json).unwrap().into_plan();
        assert_eq!(plan.engine, OWNER);
        assert!(plan.insights.is_none() && plan.view.is_none());
        assert!(!serde_json::to_string(&plan).unwrap().contains("UNTRUSTED_LABEL"));
    }
    for field in ["UNTRUSTED_FIELD", "plan_version"] {
        let json = caller_input_with(field, "1");
        let failure = serde_json::from_str::<Input>(&json).unwrap_err();
        assert!(!failure.to_string().contains("UNTRUSTED_FIELD"));
    }
}

#[test]
fn returned_plan_limits_also_apply_to_discarded_fields_and_direct_serde_inputs() {
    type Input = PlanInputWire<NoNativePlanFacts>;
    let nested = format!("{}null{}", "[".repeat(512), "]".repeat(512));
    for field in ["view", "insights"] {
        let json = caller_input_with(field, &nested);
        assert!(serde_json::from_str::<Input>(&json).is_err());
        assert!(WireShape::structure(json.as_bytes(), WireDepth::Saved, false).is_err());
    }
    let mut oversized = caller_input_with("view", r#""""#);
    oversized.truncate(oversized.len() - 2);
    oversized.extend(std::iter::repeat_n('x', crate::plan::MAX_PLAN_BYTES - oversized.len() - 1));
    oversized.push_str(r#""}"#);
    assert_eq!(oversized.len(), crate::plan::MAX_PLAN_BYTES + 1);
    let error = serde_json::from_str::<Input>(&oversized).unwrap_err();
    assert!(error.is_data());
    assert_eq!(error.to_string(), check_wire_size(oversized.len()).unwrap_err().to_string());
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
        let input = serde_json::from_slice::<PlanInputWire<NoNativePlanFacts>>(&bytes);
        assert_eq!(input.is_ok(), accepted, "direct input depth {depth}");
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, EngineOwners)]
#[engine_owners(api = crate)]
struct Claims;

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
fn projecting_catalog_facts_keeps_the_native_pair_and_never_partially_edits_the_original() {
    let source = PlanWire::from_parts(fixture(1), Some(Claims)).unwrap();
    let original = source.encode_wire().unwrap();
    let projection = source
        .project_portable(|plan| {
            plan.total_cost = 4.5;
            plan.facts.statistics_maintenance = Some("ANALYZE".into());
            Ok(())
        })
        .unwrap();
    assert!(projection.native().is_some());
    assert_eq!(projection.total_cost, 4.5);
    assert_eq!(projection.facts().statistics_maintenance.as_deref(), Some("ANALYZE"));
    for edit in [
        (|plan: &mut PortablePlan| {
            plan.total_cost = -1.0;
            Ok(())
        }) as fn(&mut PortablePlan) -> Result<()>,
        |plan| {
            plan.root.id += 1;
            Ok(())
        },
        |plan| {
            plan.engine = OTHER.clone();
            Ok(())
        },
        |plan| {
            plan.total_cost = 4.5;
            Err(invalid_plan())
        },
    ] {
        assert!(source.project_portable(edit).is_err());
    }
    assert_eq!(source.encode_wire().unwrap(), original);
}

#[test]
fn borrowed_validation_and_materialization_reject_the_same_inconsistent_plan_parts() {
    fn check(plan: PortablePlan, native: Option<Claims>, accepted: bool) {
        assert_eq!(PlanWire::<Claims>::validate_parts(&plan, native.as_ref()).is_ok(), accepted);
        assert_eq!(PlanWire::from_parts(plan, native).is_ok(), accepted);
    }

    check(fixture(2), Some(Claims), true);
    check(fixture(2), None, true);
    let mut repeated = fixture(2);
    repeated.root.children[0].id = repeated.root.id;
    check(repeated, Some(Claims), false);
    let mut foreign = fixture(1);
    foreign.engine = OTHER.clone();
    check(foreign, Some(Claims), false);
    let mut rejected = fixture(1);
    rejected.total_cost = -1.0;
    check(rejected, None, false);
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

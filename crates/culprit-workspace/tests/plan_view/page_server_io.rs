use culprit_model::t;
use culprit_model::{Unit, plan::PlanKind};
use culprit_mssql_portable::plan::MssqlPlanFacts;
use culprit_mssql_portable::plan::page_server_io::PlanPageServerIo;
use culprit_mssql_portable::plan::page_server_io::{PlanPageServerIoBuilder, PlanPageServerThread};
use culprit_portable_roster::{AnyNativePlan, BuiltinPlan as Plan};

fn plan() -> Plan {
    let fixture = super::fixture_plan();
    let mut portable = fixture.portable().clone();
    portable.kind = PlanKind::Actual;
    portable.root.children.clear();
    portable.root.runtime = None;
    Plan::new(portable).unwrap()
}
fn counters(reads: Option<&str>) -> PlanPageServerIo {
    let mut builder = PlanPageServerIoBuilder::default();
    builder.observe(PlanPageServerThread {
        thread: Some("0"),
        reads,
        read_aheads: Some("0"),
        lob_reads: Some("18446744073709551615"),
        lob_read_aheads: None,
    });
    builder.finish().unwrap()
}

#[test]
fn exact_native_metrics_and_unknowns_are_rendered_once_without_loss_or_a_numeric_shadow() {
    let mut plan = plan();
    let native = MssqlPlanFacts {
        page_server_io: [(plan.root.id, counters(Some("9007199254740993")))].into(),
        ..Default::default()
    };
    plan.set_native(Some(AnyNativePlan::Mssql(Box::new(native)))).unwrap();
    let view = crate::plan_view::inputs::plan_view(&plan, None);
    let io = view.nodes.iter().find(|node| node.id == plan.root.id).unwrap().page_server_io.as_ref().unwrap();
    assert_eq!(io.metrics.len(), 4);
    assert!(io.metrics.iter().all(|metric| metric.unit == Unit::Text && metric.value == 0.0));
    assert_eq!(io.metrics[0].text.as_deref(), Some("9007199254740993"));
    assert_eq!(io.metrics[1].text.as_deref(), Some("0"));
    assert_eq!(io.metrics[2].text.as_deref(), Some("18446744073709551615"));
    assert_eq!(io.metrics[3].text, Some(t!("view.plan_page_server_io.unknown")));
    assert_eq!(
        io.limitations,
        [t!("view.plan_page_server_io.limit.recorded"), t!("view.plan_page_server_io.limit.partial")]
    );
}

#[test]
fn operators_keep_their_own_native_counts_without_a_plan_total_or_current_execution_claim() {
    let fixture = plan();
    let mut portable = fixture.portable().clone();
    let mut child = portable.root.clone();
    child.id += 1;
    let native = MssqlPlanFacts {
        page_server_io: [(portable.root.id, counters(Some("100"))), (child.id, counters(Some("200")))].into(),
        ..Default::default()
    };
    portable.root.children.push(child);
    let plan = Plan::from_parts(portable, Some(AnyNativePlan::Mssql(Box::new(native)))).unwrap();
    let view = crate::plan_view::inputs::plan_view(&plan, None);
    let parent = view.nodes.iter().find(|node| node.id == plan.root.id).unwrap();
    let child = view.nodes.iter().find(|node| node.id != plan.root.id).unwrap();
    assert_eq!(parent.page_server_io.as_ref().unwrap().metrics[0].text.as_deref(), Some("100"));
    assert_eq!(child.page_server_io.as_ref().unwrap().metrics[0].text.as_deref(), Some("200"));
    assert_eq!(view.actual.unwrap().physical_reads, None);
    assert!(view.query.is_none());
}

#[test]
fn ordinary_plans_have_no_empty_remote_panel_or_disclaimer() {
    let mut plan = plan();
    for kind in [PlanKind::Actual, PlanKind::Estimated] {
        plan.edit_portable(|plan| {
            plan.kind = kind;
            Ok(())
        })
        .unwrap();
        let view = crate::plan_view::inputs::plan_view(&plan, None);
        assert!(view.nodes.iter().all(|node| node.page_server_io.is_none()));
    }
}

#[test]
fn invalid_metrics_cannot_be_attached_as_native_facts() {
    let mut plan = plan();
    let mut invalid = counters(Some("9"));
    invalid.reads = Some("private-saved-counter".into());
    let native = MssqlPlanFacts { page_server_io: [(plan.root.id, invalid)].into(), ..Default::default() };
    assert!(plan.set_native(Some(AnyNativePlan::Mssql(Box::new(native)))).is_err());
    let view = crate::plan_view::inputs::plan_view(&plan, None);
    assert!(view.nodes[0].page_server_io.is_none());
    assert!(!serde_json::to_string(&view).unwrap().contains("private-saved-counter"));
}

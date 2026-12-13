use culprit_portable_roster::engine_ids as ids;

use crate::fixture_admission::{
    parse_native_plan_fixture as parse_retained_fixture, parse_plan_fixture as parse_fixture_plan,
};
use crate::plans::detect;

fn portable_plan() -> String {
    serde_json::to_string(&parse_fixture_plan(SHOWPLAN).unwrap()).unwrap()
}

const SHOWPLAN: &str = r#"<ShowPlanXML><StmtSimple><QueryPlan>
    <RelOp NodeId="1" PhysicalOp="Index Seek" EstimateRows="1" EstimatedTotalSubtreeCost="0.001"/>
    </QueryPlan></StmtSimple></ShowPlanXML>"#;

#[test]
fn every_native_format_parses_without_database_provider_features() {
    let portable = portable_plan();
    let inputs = [
        ("showplan-xml", SHOWPLAN),
        (
            "postgres-json",
            r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"items","Plan Rows":1,"Total Cost":1}}]"#,
        ),
        ("yugabyte-json", include_str!("../../../engines/yugabyte/provider/tests/data/loops.json")),
        ("postgres-text", "Seq Scan on items  (cost=0.00..1.00 rows=1 width=4)"),
        (
            "mysql-json",
            r#"{"query_block":{"select_id":1,"table":{"table_name":"items","access_type":"ALL","rows_examined_per_scan":1,"rows_produced_per_join":1,"cost_info":{"prefix_cost":"1.0"}}}}"#,
        ),
        ("mysql-tree", "-> Table scan on items  (cost=1 rows=1)"),
        ("sqlite-text", "QUERY PLAN\n|--SCAN o\n`--USE TEMP B-TREE FOR ORDER BY\n"),
        ("culprit", portable.as_str()),
    ];
    for (format, text) in inputs {
        assert_eq!(detect(text), Some(format), "{format:?}");
        let plan = parse_fixture_plan(text).unwrap_or_else(|error| panic!("{format:?}: {}", error.message));
        assert!(!plan.nodes().is_empty(), "{format:?}");
    }
}

#[test]
fn native_yugabyte_context_selects_its_parser_for_an_unmarked_qpm_plan() {
    let text = include_str!("../../../engines/yugabyte/provider/tests/data/qpm.json");
    assert_eq!(detect(text), Some("postgres-json"));
    let scope = culprit_workspace::plan_io::scope(crate::fixture_admission::fixture_roster());
    assert_eq!(
        culprit_plans::detect_in(text, culprit_plans::PlanSource::Retained(&ids::YUGABYTE), true, scope)
            .unwrap()
            .unwrap()
            .tag,
        "yugabyte-json"
    );
    let plan = parse_retained_fixture(text, ids::YUGABYTE).unwrap();
    {
        assert_eq!(plan.engine, ids::YUGABYTE);
        assert!(plan.facts().estimated_cost_unavailable);
        assert!(plan.nodes().iter().all(|node| node.facts().estimated_rows_unavailable));
        assert!(plan.root.act_rows.is_none() && plan.facts().elapsed_ms.is_none());
    }
    assert_eq!(parse_fixture_plan(text).unwrap().engine, ids::POSTGRES, "pasted-plan detection is unchanged");
}

#[test]
fn native_context_cannot_relabel_a_serialized_foreign_plan() {
    let portable = portable_plan();
    assert_eq!(parse_fixture_plan(&portable).unwrap().engine, ids::MSSQL);
    assert!(parse_retained_fixture(&portable, ids::MYSQL).is_err());
    assert_eq!(parse_retained_fixture(&portable, ids::MSSQL).unwrap().engine, ids::MSSQL);
}

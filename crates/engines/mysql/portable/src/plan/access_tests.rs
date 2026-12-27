//! Advice about the cost of a read must distinguish an index probe from a buffered scan.
use super::{MysqlPlanRule, json::read_mysql_fixture, plan_maria::read_mariadb_fixture, temporary_tests::insights};
use culprit_model::plan::{NodeKind, PlanKind, PortablePlan};
use serde_json::json;

fn buffered_join(outer: u64, read: u64, buffer: Option<&str>) -> PortablePlan {
    let source = json!({"query_block": {"nested_loop": [
        {"table": {"table_name": "accounts", "access_type": "ALL", "rows_examined_per_scan": outer,
            "rows_produced_per_join": outer}},
        {"table": {"table_name": "orders", "access_type": "ALL", "rows_examined_per_scan": read,
            "rows_produced_per_join": outer, "using_join_buffer": buffer,
            "attached_condition": "orders.account_id = accounts.id"}}
    ]}});
    read_mysql_fixture(&source.to_string(), PlanKind::Estimated, None, Some("shop")).unwrap()
}

fn suggests(plan: &PortablePlan, rule: MysqlPlanRule) -> bool {
    insights(plan).iter().any(|insight| insight.rule == rule.id())
}

#[test]
fn an_index_for_a_buffered_join_needs_a_large_read_and_few_rows_to_match() {
    let advised = |outer, read, how| suggests(&buffered_join(outer, read, Some(how)), MysqlPlanRule::JoinBuffer);
    assert!(advised(999, 10_000, "hash join"));
    assert!(!advised(1_000, 10_000, "hash join"), "the outer input already has a tenth as many rows");
    assert!(!advised(20, 9_999, "hash join"), "the table is small");
    assert!(!advised(20, 10_000, "Batched Key Access"), "the plan already uses indexed lookups");
}

#[test]
fn the_loop_policy_recognizes_the_inner_buffer_in_both_engine_formats() {
    let judged = |plan: &PortablePlan| {
        let join = plan.nodes().into_iter().find(|node| node.kind == NodeKind::Join).unwrap();
        let judges_loop = crate::PLAN_POLICY.plan.query_work.judges_loop.unwrap();
        judges_loop(join)
    };
    assert!(!judged(&buffered_join(20, 10_000, None)));
    assert!(judged(&buffered_join(20, 10_000, Some("Block Nested Loop"))));
    let maria = json!({"query_block": {"nested_loop": [
        {"table": {"table_name": "accounts", "access_type": "ALL", "rows": 20}},
        {"block-nl-join": {"table": {"table_name": "orders", "access_type": "ALL", "rows": 10_000},
            "join_type": "BNL", "attached_condition": "orders.account_id = accounts.id"}}
    ]}});
    let plan = read_mariadb_fixture(&maria, &maria.to_string(), PlanKind::Estimated, None, Some("shop")).unwrap();
    assert!(judged(&plan));
}

#[test]
fn an_ignored_index_needs_both_a_large_scan_and_a_selective_filter() {
    let ignored = |read, kept| {
        let source = json!({"query_block": {"table": {
            "table_name": "orders", "access_type": "ALL", "possible_keys": ["by_region"],
            "rows_examined_per_scan": read, "rows_produced_per_join": kept,
            "attached_condition": "orders.region = 1"
        }}});
        let plan = read_mysql_fixture(&source.to_string(), PlanKind::Estimated, None, Some("shop")).unwrap();
        suggests(&plan, MysqlPlanRule::IndexIgnored)
    };
    assert!(ignored(10_000, 100));
    assert!(!ignored(9_999, 100));
    assert!(!ignored(10_000, 9_000));
}

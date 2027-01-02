use culprit_model::plan::{ParsedPlan, PlanCodec, PlanKind, Probe};
use culprit_model::{Error, PlanPolicy, Result, t};

use super::{OwnerFacts, json, shape, tree, v2};

pub(super) struct JsonCodec;

impl PlanCodec for JsonCodec {
    type Facts = OwnerFacts;

    fn parse(&self, probe: &Probe<'_>, policy: &'static PlanPolicy) -> Result<ParsedPlan<Self::Facts>> {
        let value = probe.json().ok_or_else(|| Error::invalid(t!("plans.parse.data")))?;
        let document = shape::first_document(value.as_value());
        let value = shape::first_plan(document);
        let plan = if value.get("query_block").is_some() {
            let ordered = shape::ordered_json(probe.document, probe.positioned)?;
            let ordered = shape::first_plan(&ordered);
            json::from_normalized_json(
                ordered,
                probe.document,
                PlanKind::Estimated,
                statement_from(ordered),
                None,
                *policy,
            )?
        } else {
            v2::decode(value, probe.document, statement_from(document), None)?
        };
        Ok(ParsedPlan { plan, native: None })
    }

    fn redact_raw(&self, text: &str, policy: &'static PlanPolicy) -> Result<Option<String>> {
        Ok(culprit_model::plan::redact_json_plan_for_policy(text, policy))
    }
}

fn statement_from(value: &serde_json::Value) -> Option<&str> {
    ["Query Text", "query"].into_iter().find_map(|key| value.get(key).and_then(serde_json::Value::as_str))
}

pub(super) struct TreeCodec;

impl PlanCodec for TreeCodec {
    type Facts = OwnerFacts;

    fn parse(&self, probe: &Probe<'_>, _: &'static PlanPolicy) -> Result<ParsedPlan<Self::Facts>> {
        let mut plan = tree::parse(probe.text, None, None)?;
        if !probe.text.contains("(actual ") && !probe.text.contains("(never executed)") {
            plan.kind = PlanKind::Estimated;
        }
        Ok(ParsedPlan { plan, native: None })
    }

    fn redact_raw(&self, text: &str, policy: &'static PlanPolicy) -> Result<Option<String>> {
        Ok(Some(culprit_model::plan::redact_text_plan_for_policy(text, policy)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PLAN_POLICY;

    #[test]
    fn v2_uses_native_components_over_tree_display_names() {
        let doc = r#"{"operation":"Index lookup on alias","access_type":"index",
            "table_name":"orders.2026","schema_name":"sales.eu","index_name":"by code.with dots",
            "estimated_total_cost":2,"estimated_rows":8,"actual_rows":4}"#;
        let probe = Probe::new(doc, doc, doc, doc, true).unwrap();
        let parsed = JsonCodec.parse(&probe, &PLAN_POLICY).unwrap();
        assert_eq!(parsed.plan.kind, PlanKind::Actual);
        let relation = parsed.plan.root.names.relation.unwrap();
        assert_eq!(relation.schema.unwrap().as_str(), "sales.eu");
        assert_eq!(relation.relation.as_str(), "orders.2026");
        assert_eq!(parsed.plan.root.names.index.unwrap().as_str(), "by code.with dots");
    }

    /// An answer of MySQL 9.7.4 without most of its costs. The filter was added by hand, for the value in it.
    const OF_9_7: &str = concat!(
        r#"{"query":"/* select#1 */ select `a`.`value` AS `value` from `shop`.`orders` `a` join `shop`.`items` `b` "#,
        r#"where ((`b`.`id` = `a`.`id`) and (`a`.`name` = 'Mary'))","query_plan":{"inputs":[
        {"alias":"a","operation":"Filter: (a.`name` = 'Mary')","access_type":"filter","condition":"(a.`name` = 'Mary')",
         "filter_columns":["shop.a.name"],"estimated_rows":1.0,"estimated_total_cost":0.55,"inputs":[
        {"alias":"a","operation":"Table scan on a","table_name":"orders","access_type":"table","schema_name":"shop",
         "estimated_rows":3.0,"estimated_total_cost":0.55,"estimated_first_row_cost":0.3}]},
        {"alias":"b","covering":true,"operation":"Single-row covering index lookup on b using PRIMARY (id = a.id)",
         "index_name":"PRIMARY","table_name":"items","access_type":"index","key_columns":["id"],"schema_name":"shop",
         "estimated_rows":1.0,"lookup_condition":"id = a.id","index_access_type":"index_lookup",
         "lookup_references":["shop.a.id"],"estimated_total_cost":0.28}],"join_type":"inner join",
        "operation":"Nested loop inner join","access_type":"join","estimated_rows":3.0,"join_algorithm":"nested_loop",
        "estimated_total_cost":1.6},"query_type":"select","json_schema_version":"2.0"}"#
    );

    #[test]
    fn a_plan_of_mysql_9_7_is_read_with_its_statement() {
        let probe = Probe::new(OF_9_7, OF_9_7, OF_9_7, OF_9_7, true).unwrap();
        (super::super::CODEC_MYSQL_JSON.preflight)(&probe).unwrap();
        let plan = JsonCodec.parse(&probe, &PLAN_POLICY).unwrap().plan;
        let objects: Vec<_> = plan.nodes().into_iter().filter_map(|node| node.object.as_deref()).collect();
        assert_eq!(objects, ["shop.orders", "shop.items"]);
        assert_eq!(
            (plan.kind, plan.total_cost, plan.root.op.as_str()),
            (PlanKind::Estimated, 1.6, "Nested loop inner join")
        );
        assert!(plan.statement.unwrap().contains("from `shop`.`orders`"));
        // The server's answer about a running statement has no statement in it, and Culprit knows it already.
        let live = json::read_mysql_fixture(OF_9_7, PlanKind::Estimated, Some("SELECT 1"), Some("shop")).unwrap();
        assert_eq!((live.statement.as_deref(), live.root.children.len()), (Some("SELECT 1"), 2));
    }

    #[test]
    fn a_plan_of_mysql_9_7_is_shared_without_the_values_of_its_statement() {
        let shared = JsonCodec.redact_raw(OF_9_7, &PLAN_POLICY).unwrap().unwrap();
        assert!(!shared.contains("Mary"), "{shared}");
        for kept in ["Nested loop inner join", "\"orders\"", "\"estimated_first_row_cost\": 0.3", "\"shop.a.id\""] {
            assert!(shared.contains(kept), "{kept}: {shared}");
        }
    }

    /// For an `UPDATE`, the new form of MySQL 9.7 has no plan at all.
    #[test]
    fn an_answer_without_a_plan_says_how_to_get_one() {
        let doc = r#"{"query_plan":{"operation":"<not executable by iterator executor>"},"query_type":"update",
            "json_schema_version":"2.0"}"#;
        let probe = Probe::new(doc, doc, doc, doc, true).unwrap();
        let said = "MySQL's new JSON format has no plan for this statement. Run SET SESSION explain_json_format_version = 1, \
                    then EXPLAIN FORMAT=JSON again.";
        assert_eq!(JsonCodec.parse(&probe, &PLAN_POLICY).err().unwrap().message, said);
        assert_eq!(json::read_mysql_fixture(doc, PlanKind::Estimated, None, None).unwrap_err().message, said);
    }

    #[test]
    fn wrapped_v1_preserves_repeated_mariadb_tables() {
        let raw = r#"{"query_block":{"nested_loop":[{"table":{"table_name":"orders","rows":1},"table":{"table_name":"items","rows":2}}]}}"#;
        let doc = serde_json::json!({"EXPLAIN": raw}).to_string();
        let probe = Probe::new(&doc, &doc, &doc, &doc, true).unwrap();
        (super::super::CODEC_MYSQL_JSON.preflight)(&probe).unwrap();
        let parsed = JsonCodec.parse(&probe, &PLAN_POLICY).unwrap();
        let objects: Vec<_> = parsed.plan.nodes().into_iter().filter_map(|node| node.object.as_deref()).collect();
        assert_eq!(objects, ["orders", "items"]);
    }
}

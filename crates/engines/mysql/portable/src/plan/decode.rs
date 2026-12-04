use culprit_model::plan::{ParsedPlan, PlanCodec, PlanKind, Probe};
use culprit_model::{Error, PlanPolicy, Result, t};

use super::{OwnerFacts, json, shape, tree, v2};

pub(super) struct JsonCodec;

impl PlanCodec for JsonCodec {
    type Facts = OwnerFacts;

    fn parse(&self, probe: &Probe<'_>, policy: &'static PlanPolicy) -> Result<ParsedPlan<Self::Facts>> {
        let value = probe.json().ok_or_else(|| Error::invalid(t!("plans.parse.data")))?;
        let value = shape::first_plan(value.as_value());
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
            v2::decode(value, probe.document, statement_from(value), None)?
        };
        Ok(ParsedPlan { plan, native: None })
    }

    fn redact_raw(&self, text: &str, policy: &'static PlanPolicy) -> Result<Option<String>> {
        Ok(Some(culprit_model::plan::redact_json_plan(text, policy.grammar())))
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
        Ok(Some(culprit_model::plan::redact_text_plan(text, policy.grammar())))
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

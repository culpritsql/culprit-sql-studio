//! PostgreSQL-specific advice from the selected plan's typed measurements.

use culprit_model::i18n::recipe;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{
    Error, Result, Severity, format,
    plan::{
        ContributionInput, INDEX_KEEPS_AT_MOST, InsightArea, InsightDraft, NodeKind, PlanContributions, PlanInsight,
        PlanKind, PlanNode, PlanRelationName, PortablePlan, SqlIdent, subtree_share,
    },
    plan_facts::PlanParentRelationship,
    t,
};

use super::{OwnerFacts, PostgresPlanRule};

pub(super) static HOOKS: PlanContributions<OwnerFacts> =
    PlanContributions { runtime_inputs: None, project_type_schema: None, insights, view: |_, _, _| Ok(()) };

fn insights(input: ContributionInput<'_>, _: Option<&OwnerFacts>, out: &mut Vec<PlanInsight>) -> Result<()> {
    if input.plan.engine != crate::ID || input.policy.id() != crate::ID {
        return Err(Error::invalid(t!("engine.plans.source_engine_mismatch")));
    }
    let nodes = input.plan.nodes();
    let drafts = partition_filtering(input.plan, &nodes, input.policy.grammar())
        .into_iter()
        .chain(heap_fetches(&input, &nodes))
        .chain(lossy_bitmap(input.plan, &nodes, input.policy.grammar()))
        .chain(workers_short(input.plan, &nodes))
        .chain(jit(input.plan));
    out.extend(drafts.map(|draft| draft.finish(input.plan, input.policy)));
    Ok(())
}

type RelationKey<'a> = (Option<&'a str>, Option<&'a str>, &'a str);

fn relation_key(relation: &PlanRelationName) -> RelationKey<'_> {
    (
        relation.catalog.as_ref().map(SqlIdent::as_str),
        relation.schema.as_ref().map(SqlIdent::as_str),
        relation.relation.as_str(),
    )
}

fn display_relation((catalog, schema, table): RelationKey<'_>, grammar: &culprit_model::GrammarProfile) -> String {
    [catalog, schema, Some(table)]
        .into_iter()
        .flatten()
        .map(|part| culprit_model::plan::format_plan_ident_for_grammar(part, grammar))
        .collect::<Vec<_>>()
        .join(".")
}

fn partition_filtering(
    plan: &PortablePlan,
    nodes: &[&PlanNode],
    grammar: &culprit_model::GrammarProfile,
) -> Vec<InsightDraft> {
    if plan.kind != PlanKind::Actual {
        return Vec::new();
    }
    let mut groups = BTreeMap::<RelationKey<'_>, Vec<&PlanNode>>::new();
    for &node in nodes {
        if node.act_executions.is_some_and(|runs| runs > 0.0)
            && node.predicate.is_some()
            && node.act_rows.is_some()
            && node.names.relation.is_some()
            && let Some(parent) = node.names.partition_parent.as_ref()
        {
            groups.entry(relation_key(parent)).or_default().push(node);
        }
    }
    groups
        .into_iter()
        .filter_map(|(parent, nodes)| {
            let partitions =
                nodes.iter().filter_map(|node| node.names.relation.as_ref().map(relation_key)).collect::<BTreeSet<_>>();
            let count = partitions.len();
            let returned: f64 = nodes.iter().map(|node| node.rows_out()).sum();
            let read: f64 = nodes.iter().map(|node| node.rows_read_or_out()).sum();
            if count < 16 || read < 100_000.0 || returned / read.max(1.0) > INDEX_KEEPS_AT_MOST {
                return None;
            }
            let mut draft = InsightDraft::new(
                PostgresPlanRule::PartitionFiltering.id(),
                InsightArea::Query,
                0.1,
                nodes.iter().map(|node| node.id).collect(),
            );
            draft.fixed_weight = true;
            draft.cap = Severity::Low;
            draft.title = recipe(|| {
                t!(
                    "insight.partition_filtering.title",
                    n = count,
                    count = format::digits(count.to_string()),
                    table = display_relation(parent, grammar)
                )
            });
            draft.detail = message!(
                "insight.partition_filtering.detail",
                n = read,
                read = MessageValue::Count(read),
                returned = MessageValue::Count(returned)
            );
            draft.fix = message!("insight.partition_filtering.fix");
            draft.verify = message!("insight.partition_filtering.verify");
            Some(draft)
        })
        .collect()
}

fn table_target(node: &PlanNode) -> Option<&PlanRelationName> {
    node.advice_relation(crate::PLAN_POLICY.plan).or(node.names.relation.as_ref())
}

fn table_label(node: &PlanNode, grammar: &culprit_model::GrammarProfile) -> String {
    table_target(node).map_or_else(
        || node.op.clone(),
        |name| culprit_model::plan::format_plan_ident_for_grammar(name.relation.as_str(), grammar),
    )
}

fn heap_fetches(input: &ContributionInput<'_>, nodes: &[&PlanNode]) -> Option<InsightDraft> {
    let (node, fetches) = nodes.iter().copied().find_map(|node| {
        let fetches = node.facts.heap_fetches?;
        (node.kind == NodeKind::Seek && fetches >= 1_000.0 && fetches >= 0.1 * node.rows_out())
            .then_some((node, fetches))
    })?;
    let mut draft = InsightDraft::new(
        PostgresPlanRule::HeapFetches.id(),
        InsightArea::Server,
        input.plan.cost_share(node),
        vec![node.id],
    );
    draft.cap = Severity::Medium;
    let table = table_label(node, input.policy.grammar());
    draft.title =
        recipe(|| t!("insight.heap_fetches.title", table = &table, n = fetches, times = format::count(fetches)));
    draft.detail = message!("insight.heap_fetches.detail");
    draft.fix = message!("insight.heap_fetches.fix", table = &table);
    draft.fix_sql = table_target(node).and_then(|target| {
        if target.catalog.is_some() {
            return None;
        }
        use crate::advice_fragments as sql;
        let mut b = culprit_model::AdviceSql::builder();
        b.fragment(sql::VACUUM_ANALYZE)
            .qualified_object(
                &target.qualified_parts()?,
                &sql::ADVICE_SYNTAX,
                culprit_model::AdviceIdentifierQuote::Engine,
            )
            .fragment(sql::family::SEMICOLON);
        Some(b.build())
    });
    draft.verify = message!("insight.heap_fetches.verify");
    Some(draft)
}

fn bitmap_has_possible_brin(node: &PlanNode) -> bool {
    let mut pending = vec![node];
    let (mut combined, mut has_index, mut all_marked, mut brin) = (false, false, true, false);
    while let Some(step) = pending.pop() {
        if step.kind == NodeKind::Seek {
            has_index = true;
            all_marked &= step.facts.index_method.is_some();
            brin |= step.reads_brin();
        } else if step.id == node.id || step.facts.bitmap_operation.is_some() {
            combined |= step.facts.bitmap_operation.is_some();
            pending.extend(step.children.iter().filter(|child| {
                !matches!(
                    child.facts.parent_relationship,
                    Some(
                        PlanParentRelationship::InitPlan
                            | PlanParentRelationship::SubPlan
                            | PlanParentRelationship::Cte
                    )
                )
            }));
        }
    }
    if has_index && all_marked { brin } else { combined }
}

fn lossy_bitmap(
    plan: &PortablePlan,
    nodes: &[&PlanNode],
    grammar: &culprit_model::GrammarProfile,
) -> Option<InsightDraft> {
    let (node, lossy) = nodes.iter().copied().find_map(|node| {
        let lossy = node.facts.lossy_heap_blocks?;
        let exact = node.facts.exact_heap_blocks?;
        (lossy > 0.0 && exact > 0.0).then_some((node, lossy))
    })?;
    let maybe_brin = bitmap_has_possible_brin(node);
    let mut draft = InsightDraft::new(
        PostgresPlanRule::LossyBitmap.id(),
        InsightArea::Memory,
        plan.cost_share(node),
        vec![node.id],
    );
    draft.cap = if maybe_brin { Severity::Low } else { Severity::Medium };
    let (table, pages) = (table_label(node, grammar), format::count(lossy));
    draft.title = if maybe_brin {
        recipe(|| t!("insight.lossy_bitmap.title_pages", table = &table, n = lossy, pages = &pages))
    } else {
        recipe(|| t!("insight.lossy_bitmap.title", table = &table))
    };
    let rechecked = node.facts.rows_removed_by_recheck.unwrap_or(0.0) * node.act_executions.unwrap_or(1.0).max(1.0);
    draft.detail = if rechecked > 0.0 {
        message!(
            "insight.lossy_bitmap.detail_rechecked",
            n = lossy,
            pages = MessageValue::Count(lossy),
            rechecked = MessageValue::Count(rechecked)
        )
    } else {
        message!("insight.lossy_bitmap.detail", n = lossy, pages = MessageValue::Count(lossy))
    };
    if maybe_brin {
        draft.detail = Message::append_paragraph(draft.detail, message!("insight.lossy_bitmap.detail_brin"));
    }
    draft.fix = message!("insight.lossy_bitmap.fix");
    draft.fix_sql = Some(culprit_model::AdviceSql::from_fragment(crate::advice_fragments::WORK_MEM_PROBE));
    draft.verify = message!("insight.lossy_bitmap.verify");
    Some(draft)
}

fn workers_short(plan: &PortablePlan, nodes: &[&PlanNode]) -> Option<InsightDraft> {
    let (node, planned, launched) = nodes.iter().copied().find_map(|node| {
        let planned = f64::from(node.facts.workers_planned?);
        let launched = f64::from(node.facts.workers_launched?);
        (node.act_executions.is_none_or(|runs| runs > 0.0) && planned > launched).then_some((node, planned, launched))
    })?;
    let mut draft = InsightDraft::new(
        PostgresPlanRule::WorkersShort.id(),
        InsightArea::Server,
        subtree_share(plan, node),
        vec![node.id],
    );
    draft.subtree = true;
    draft.cap = Severity::Medium;
    draft.title = recipe(|| {
        t!(
            "insight.workers_short.title",
            n = planned,
            planned = format::count(planned),
            launched = format::count(launched)
        )
    });
    draft.detail = message!("insight.workers_short.detail");
    draft.fix = message!("insight.workers_short.fix");
    draft.verify = message!("insight.workers_short.verify");
    Some(draft)
}

fn jit(plan: &PortablePlan) -> Option<InsightDraft> {
    let total = plan.facts.jit_time_ms?;
    let execution = plan.facts.elapsed_ms;
    if total < 10.0 || execution.is_some_and(|elapsed| total < 0.2 * elapsed) {
        return None;
    }
    let share = execution.map(|elapsed| (total / elapsed.max(total)).min(1.0));
    // Execution includes compilation. If compiling took at least as long as everything else it cannot win that time back.
    let dominates = share.is_some_and(|share| share >= 0.5);
    let mut draft =
        InsightDraft::new(PostgresPlanRule::Jit.id(), InsightArea::Server, share.unwrap_or(0.2), vec![plan.root.id]);
    draft.fixed_weight = share.is_none();
    draft.cost_ms = Some(total);
    draft.cap = if dominates { Severity::Medium } else { Severity::Low };
    draft.title = match execution {
        Some(elapsed) => {
            recipe(|| t!("insight.jit.title_of", time = format::duration(total), ran = format::duration(elapsed)))
        }
        None => recipe(|| t!("insight.jit.title", time = format::duration(total))),
    };
    draft.detail = Message::paragraph(vec![
        message!("insight.jit.detail"),
        if dominates { message!("insight.jit.detail_dominates") } else { message!("insight.jit.detail_may_pay") },
    ]);
    draft.fix = if dominates { message!("insight.jit.fix_dominates") } else { message!("insight.jit.fix") };
    let advice = if dominates { crate::advice_fragments::JIT_ROLE } else { crate::advice_fragments::JIT_SESSION };
    draft.fix_sql = Some(culprit_model::AdviceSql::from_fragment(advice));
    draft.verify = message!("insight.jit.verify");
    Some(draft)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::PlanViewContext;
    use serde_json::json;

    #[test]
    fn heap_fetches_need_both_a_large_count_and_a_material_share_of_a_seek() {
        let context = PlanViewContext { measurement: None, runs: None, insights: None };
        let warned = |kind, fetches, rows| {
            let data = json!({"Plan":{
                "Node Type":kind, "Relation Name":"orders", "Heap Fetches":fetches,
                "Actual Rows":rows, "Actual Loops":1
            }});
            let plan = super::super::from_value(&data, PlanKind::Actual, None, None).unwrap().plan;
            let input = ContributionInput { plan: &plan, policy: &crate::PLAN_POLICY, context: &context };
            heap_fetches(&input, &[&plan.root]).is_some()
        };
        assert!(warned("Index Only Scan", 1_000, 10_000));
        assert!(!warned("Index Only Scan", 999, 1_000));
        assert!(!warned("Index Only Scan", 1_000, 10_001));
        assert!(!warned("Seq Scan", 1_000, 1_000));
    }

    #[test]
    fn all_five_owner_rules_follow_typed_evidence_after_removing_display_fields() {
        let partitions: Vec<_> = (0..16)
            .map(|id| {
                json!({
                    "Node Type":"Seq Scan", "Relation Name":format!("orders_{id}"), "Schema":"shop", "Actual Loops":1,
                    "Actual Rows":1, "Rows Removed by Filter":10_000, "Filter":"state = 1"
                })
            })
            .collect();
        let data = json!({
            "Execution Time":100, "JIT":{"Timing":{"Total":60}},
            "Plan":{"Node Type":"Gather","Workers Planned":2,"Workers Launched":0,"Actual Loops":1,"Plans":[
                {"Node Type":"Append","Plans":partitions},
                {"Node Type":"Index Only Scan","Schema":"shop.with.dot","Relation Name":"orders using logs",
                    "Heap Fetches":1000,"Actual Rows":100,"Actual Loops":1},
                {"Node Type":"Bitmap Heap Scan","Relation Name":"orders","Lossy Heap Blocks":30,"Exact Heap Blocks":1,
                    "Plans":[{"Node Type":"BitmapAnd","Plans":[{"Node Type":"Bitmap Index Scan","Index Name":"ix_orders"}]}]}
            ]}
        });
        let mut plan = super::super::from_value(&data, PlanKind::Actual, None, None).unwrap().plan;
        let parent = PlanRelationName {
            catalog: None,
            schema: Some(SqlIdent::new("shop").unwrap()),
            relation: SqlIdent::new("orders").unwrap(),
        };
        for partition in &mut plan.root.children[0].children {
            partition.names.partition_parent = Some(parent.clone());
        }
        fn clear(node: &mut PlanNode) {
            node.props.clear();
            node.op.clear();
            node.detail = None;
            node.object = None;
            node.index = None;
            node.children.iter_mut().for_each(clear);
        }
        clear(&mut plan.root);
        let context = PlanViewContext { measurement: None, runs: None, insights: None };
        let collect = |plan: &PortablePlan| {
            let mut rows = Vec::new();
            (HOOKS.insights)(
                ContributionInput { plan, policy: &crate::PLAN_POLICY, context: &context },
                None,
                &mut rows,
            )
            .unwrap();
            rows
        };
        let rows = collect(&plan);
        let ids: Vec<_> = rows.iter().map(|insight| insight.rule.as_str()).collect();
        assert_eq!(ids, ["partition-filtering", "heap-fetches", "lossy-bitmap", "workers-short", "jit"]);
        let policy = crate::PLAN_POLICY;
        let sql = rows[1].fix_sql.as_ref().map(|sql| {
            sql.render(culprit_model::AdviceDisclosure::Granted, policy.dialect(), policy.grammar()).unwrap()
        });
        assert_eq!(sql.as_deref(), Some(r#"VACUUM (ANALYZE) "shop.with.dot"."orders using logs";"#));
        assert_eq!(rows[2].severity, Severity::Low);
        assert_eq!(rows[4].severity, Severity::Medium);
        assert_eq!(rows[4].impact, 0.6);
        plan.root.children[1].names.relation.as_mut().unwrap().schema = None;
        assert!(collect(&plan)[1].fix_sql.is_none());
    }
}

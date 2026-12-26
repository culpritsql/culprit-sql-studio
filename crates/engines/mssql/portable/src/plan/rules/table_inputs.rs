//! Rows that a step reads from a table variable, a parameter, a temporary table or a function. No index and no statistics of a
//! stored table explain them.

use super::access::AccessMeasurement;
use super::*;
use culprit_model::plan_facts::RelationalInputKind;
use culprit_model::{
    PortablePlanRule,
    i18n::{Message, MessageValue, recipe},
    message,
};

/// The shared rules explain a wrong estimate with the statistics of a stored table, and a filter with an index on one. Such rows
/// have neither, so the finding says here what does help.
pub(super) fn correct_advice(cx: &Cx<'_>, told: &mut [PlanInsight]) {
    let [misestimate, scan_filter] =
        [PortablePlanRule::Misestimate, PortablePlanRule::ScanFilter].map(|rule| rule.id());
    for insight in told {
        let steps = || cx.nodes.iter().copied().filter(|node| insight.nodes.first() == Some(&node.id));
        let input = steps().find(|node| relational_input_kind(node).is_some());
        if insight.rule == misestimate {
            if let Some(node) = input {
                explain_estimate(cx, node, insight);
            } else if steps().any(|node| parameters::access_mismatch(cx, node).is_some()) {
                insight.fix = message!("insight.parameter_context.access_fix").into();
                insight.fix_sql = None;
            }
        } else if insight.rule == scan_filter
            && let Some(node) = input
        {
            insight.fix = advice_of(node).into();
            insight.fix_sql = None;
            insight.verify = message!("insight.relational_input.verify").into();
        }
    }
}

fn advice_of(node: &PlanNode) -> Message {
    let kind = relational_input_kind(node).unwrap_or(RelationalInputKind::Unknown);
    advice(kind, &leaf_label(node, crate::PLAN_POLICY.grammar()).unwrap_or_else(|| node.op.clone()))
}

pub(super) fn advice(kind: RelationalInputKind, table: &str) -> Message {
    match kind {
        RelationalInputKind::TableValuedParameter => message!("insight.misestimate.fix.tvp", table = table),
        RelationalInputKind::LocalTableVariable => {
            message!("insight.misestimate.fix.local_table_variable", table = table)
        }
        RelationalInputKind::TemporaryTable => message!("insight.misestimate.fix.temporary_table", table = table),
        RelationalInputKind::TableValuedFunction => message!("insight.misestimate.fix.tvf", table = table),
        RelationalInputKind::Unknown => {
            message!("insight.misestimate.fix.unknown_relational_input", table = table)
        }
    }
}

fn explain_estimate(cx: &Cx<'_>, node: &PlanNode, insight: &mut PlanInsight) {
    let kind = relational_input_kind(node).unwrap_or(RelationalInputKind::Unknown);
    let mut cause =
        vec![message!("insight.misestimate.detail.relational_input", kind = MessageValue::keyword(input_key(kind)))];
    let mut fix = advice_of(node);
    if let Some(access) = AccessMeasurement::from_node(cx, node) {
        cause.push(access.detail());
        cause.extend(access.root_output_detail(cx, node));
        fix = Message::prepend_paragraph(access.investigation(), fix);
    }
    insight.detail = Message::paragraph(cause).into();
    insight.fix = fix.into();
    insight.fix_sql = None;
    insight.verify = message!("insight.relational_input.verify").into();
}

fn input_key(kind: RelationalInputKind) -> &'static str {
    match kind {
        RelationalInputKind::TableValuedParameter => "tvp",
        RelationalInputKind::LocalTableVariable => "local",
        RelationalInputKind::TemporaryTable => "temporary",
        RelationalInputKind::TableValuedFunction => "tvf",
        RelationalInputKind::Unknown => "other",
    }
}

const MAX_ACCESS_CONCERNS: usize = 2;

/// Output can match its estimate while unexpectedly high access is offset by a lower kept fraction. Only actual
/// underestimation is evidence here: fewer accessed rows can follow early termination of a correctly estimated run.
/// `told` are the insights that explain a wrong estimate of the output already.
pub(super) fn access_misestimates(cx: &Cx<'_>, told: &[PlanInsight]) -> Vec<Draft> {
    if cx.plan.kind != PlanKind::Actual || !cx.node_ids_unique {
        return Vec::new();
    }
    let output = PortablePlanRule::Misestimate.id();
    let mut candidates: Vec<_> = cx
        .nodes
        .iter()
        .copied()
        .filter(|node| !told.iter().any(|insight| insight.rule == output && insight.nodes.contains(&node.id)))
        .filter(|node| relational_input_kind(node).is_some())
        .filter_map(|node| {
            let access = AccessMeasurement::from_node(cx, node)?;
            access.underestimated().then_some((node, access))
        })
        .collect();
    candidates.sort_by(|left, right| right.1.actual_accessed().total_cmp(&left.1.actual_accessed()));
    candidates.into_iter().take(MAX_ACCESS_CONCERNS).map(|(node, access)| access_concern(cx, node, &access)).collect()
}

fn access_concern(cx: &Cx<'_>, node: &PlanNode, access: &AccessMeasurement) -> Draft {
    let input = what_for(node, cx.policy.grammar());
    let mut concern =
        Draft::new(MssqlPlanRule::RelationalInputAccess.id(), InsightArea::Statistics, cx.share(node), vec![node.id]);
    concern.cap = Severity::Medium;
    concern.title = recipe(|| {
        t!(
            "insight.relational_input_access.title",
            input = &input,
            estimated = rows_text(access.estimated_accessed()),
            actual = rows_text(access.actual_accessed())
        )
    });
    let mut detail = vec![access.detail()];
    detail.extend(access.output_detail());
    detail.extend(access.root_output_detail(cx, node));
    concern.detail = Message::paragraph(detail);
    concern.fix = Message::paragraph(vec![access.investigation(), advice_of(node)]);
    concern.verify = message!("insight.relational_input.verify");
    concern
}

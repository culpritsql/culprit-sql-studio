//! Structural scaling observations. They preserve pagination/partition semantics and never infer an index from shape.

use super::*;
use culprit_model::i18n::recipe;
use culprit_model::message;

pub(super) fn deep_pagination(cx: &Cx) -> Vec<InsightDraft> {
    let Some(offset) = cx
        .plan
        .statement
        .as_deref()
        .and_then(|s| culprit_model::sql::offset_count_for_grammar(s, cx.input.grammar()))
        .filter(|v| *v >= 10_000.0)
    else {
        return vec![];
    };
    let n = cx
        .nodes
        .iter()
        .copied()
        .find(|n| n.op.to_ascii_lowercase().starts_with("limit") || n.op == "Top")
        .unwrap_or(&cx.plan.root);
    let mut d = InsightDraft::new(PortablePlanRule::DeepPagination.id(), InsightArea::Query, cx.subtree(n), vec![n.id]);
    d.subtree = true;
    d.cap = Severity::Medium;
    d.title = recipe(|| t!("insight.deep_pagination.title", n = offset, count = format::count(offset)));
    d.detail = message!("insight.deep_pagination.detail");
    d.fix = message!("insight.deep_pagination.fix");
    d.verify = message!("insight.deep_pagination.verify");
    vec![d]
}

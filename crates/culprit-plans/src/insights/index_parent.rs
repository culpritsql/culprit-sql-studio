//! A native original view kind refuses table-index advice without joining a current catalog by name.

use super::*;

/// Direct original ownership, or one objectless operator whose owned inputs are all the same known native view.
/// False means unproved here; it never establishes an ordinary table from a missing/general native index kind.
pub fn original_indexed_view_input(policy: &culprit_model::PlanProfile, primary: &PlanNode) -> bool {
    if primary.advice_relation(policy).is_some() {
        return primary.facts().relation_kind == Some(culprit_model::plan::PlanRelationKind::IndexedView);
    }
    let mut descendants = Vec::new();
    primary.walk(&mut descendants);
    let mut objects = descendants.into_iter().filter(|node| node.advice_relation(policy).is_some());
    let Some(first) = objects.next() else { return false };
    first.facts().relation_kind == Some(culprit_model::plan::PlanRelationKind::IndexedView)
        && objects.all(|node| {
            node.advice_relation(policy) == first.advice_relation(policy)
                && node.facts().relation_kind == Some(culprit_model::plan::PlanRelationKind::IndexedView)
        })
}
pub(super) fn is_original_indexed_view(cx: &Cx<'_>, draft: &InsightDraft) -> bool {
    if draft.area != InsightArea::Index || !cx.node_ids_unique {
        return false;
    }
    if let Some(subject) = draft.index_subject_node.and_then(|id| cx.node(id)) {
        return subject.facts().relation_kind == Some(culprit_model::plan::PlanRelationKind::IndexedView);
    }
    if let Some(target) = draft.index_hint.as_ref().and_then(|hint| hint.target.as_ref()) {
        let mut owners = cx
            .nodes
            .iter()
            .filter(|node| {
                node.advice_relation(cx.input.policy().plan).is_some_and(|object| same_original_subject(object, target))
            })
            .peekable();
        return owners.peek().is_some()
            && owners
                .all(|node| node.facts().relation_kind == Some(culprit_model::plan::PlanRelationKind::IndexedView));
    }
    draft
        .nodes
        .first()
        .and_then(|id| cx.node(*id))
        .is_some_and(|node| original_indexed_view_input(cx.input.policy().plan, node))
}
/// Only the original qualified subject can narrow an original hint; an unqualified leaf supplies no owner.
pub(super) fn same_original_subject(
    object: &culprit_model::plan::PlanRelationName,
    requested: &culprit_model::plan::PlanRelationName,
) -> bool {
    let same = |left: &culprit_model::plan::SqlIdent, right: &culprit_model::plan::SqlIdent| {
        left.as_str().eq_ignore_ascii_case(right.as_str())
    };
    object.schema.as_ref().zip(requested.schema.as_ref()).is_some_and(|(left, right)| same(left, right))
        && same(&object.relation, &requested.relation)
        && match (&object.catalog, &requested.catalog) {
            (None, None) => true,
            (Some(left), Some(right)) => same(left, right),
            _ => false,
        }
}

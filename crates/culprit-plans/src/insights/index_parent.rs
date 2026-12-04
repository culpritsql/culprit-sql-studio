//! A native original view kind refuses table-index advice without joining a current catalog by name.
use culprit_core::engines::ids;

use super::*;

/// Direct original ownership, or one objectless operator whose owned inputs are all the same known native view.
/// False means unproved here; it never establishes an ordinary table from a missing/general native index kind.
pub fn original_indexed_view_input(engine: EngineId, primary: &PlanNode) -> bool {
    if engine != ids::MSSQL {
        return false;
    }
    if actionable_relation(primary).is_some() {
        return primary.facts().relation_kind == Some(culprit_core::plan::PlanRelationKind::IndexedView);
    }
    let mut descendants = Vec::new();
    primary.walk(&mut descendants);
    let mut objects = descendants.into_iter().filter(|node| actionable_relation(node).is_some());
    let Some(first) = objects.next() else { return false };
    first.facts().relation_kind == Some(culprit_core::plan::PlanRelationKind::IndexedView)
        && objects.all(|node| {
            actionable_relation(node) == actionable_relation(first)
                && node.facts().relation_kind == Some(culprit_core::plan::PlanRelationKind::IndexedView)
        })
}
pub(super) fn is_original_indexed_view(cx: &Cx<'_>, draft: &Draft) -> bool {
    if cx.engine() != ids::MSSQL || draft.area != InsightArea::Index || !cx.node_ids_unique {
        return false;
    }
    if let Some(subject) = draft.index_subject_node.and_then(|id| cx.node(id)) {
        return subject.facts().relation_kind == Some(culprit_core::plan::PlanRelationKind::IndexedView);
    }
    if let Some(target) = draft.index_hint.as_ref().and_then(|hint| hint.target.as_ref()) {
        let mut owners = cx
            .nodes
            .iter()
            .filter(|node| actionable_relation(node).is_some_and(|object| same_original_subject(object, target)))
            .peekable();
        return owners.peek().is_some()
            && owners
                .all(|node| node.facts().relation_kind == Some(culprit_core::plan::PlanRelationKind::IndexedView));
    }
    draft
        .nodes
        .first()
        .and_then(|id| cx.node(*id))
        .is_some_and(|primary| original_indexed_view_input(cx.engine(), primary))
}
/// Only the original qualified subject can narrow an original hint; an unqualified leaf supplies no owner.
pub(super) fn same_original_subject(
    object: &culprit_core::plan::PlanRelationName,
    requested: &culprit_core::plan::PlanRelationName,
) -> bool {
    let same = |left: &culprit_core::plan::SqlIdent, right: &culprit_core::plan::SqlIdent| {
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

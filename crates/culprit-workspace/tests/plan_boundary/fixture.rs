use culprit_model::{PortablePlan as Plan, PortablePlan};

/// Build a new checked pair when a synthetic fixture changes its owner or tree.
pub(crate) fn edit<R>(plan: &mut Plan, edit: impl FnOnce(&mut PortablePlan) -> R) -> R {
    let mut portable = plan.portable().clone();
    let result = edit(&mut portable);
    let originals = plan.nodes().into_iter().map(|node| (node.id, node)).collect();
    fixture_names(&mut portable.root, &originals);
    *plan = Plan::from_parts(portable, plan.native().cloned()).expect("coherent test fixture");
    result
}

/// Decode names explicitly supplied by these synthetic test cases.
pub(crate) fn relation(fixture_name: &str) -> Option<culprit_model::PlanRelationName> {
    let parts = culprit_model::sql::identifier_parts(fixture_name)?;
    let identifier = |value: &String| culprit_model::SqlIdent::new(value.as_str()).ok();
    let (catalog, schema, relation) = match parts.as_slice() {
        [catalog, schema, relation] => (identifier(catalog), identifier(schema), identifier(relation)?),
        [schema, relation] => (None, identifier(schema), identifier(relation)?),
        [relation] => (None, None, identifier(relation)?),
        _ => return None,
    };
    Some(culprit_model::PlanRelationName { catalog, schema, relation })
}

/// Keep deliberately edited synthetic labels and their typed fixture names in step.
fn fixture_names(
    node: &mut culprit_model::PlanNode,
    original: &std::collections::BTreeMap<u32, &culprit_model::PlanNode>,
) {
    let old = original.get(&node.id);
    if old.is_none_or(|old| node.object != old.object && node.names.relation == old.names.relation) {
        node.names.relation = node.object.as_deref().and_then(relation);
    }
    if old.is_none_or(|old| node.index != old.index && node.names.index == old.names.index) {
        node.names.index = node.index.as_deref().and_then(|index| {
            let parts = culprit_model::sql::identifier_parts(index)?;
            culprit_model::SqlIdent::new(parts.last()?.as_str()).ok()
        });
    }
    if node.names.alias.is_none() {
        node.names.alias =
            node.facts().table_alias.as_deref().and_then(|alias| culprit_model::SqlIdent::new(alias).ok());
    }
    for child in &mut node.children {
        fixture_names(child, original);
    }
}

pub(crate) fn set_names(root: &mut culprit_model::PlanNode) {
    fixture_names(root, &std::collections::BTreeMap::new());
}

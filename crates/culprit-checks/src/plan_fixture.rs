use culprit_core::{Plan, PortablePlan};

/// Build a new checked pair when a synthetic fixture changes its owner or tree.
pub(crate) fn edit<R>(plan: &mut Plan, edit: impl FnOnce(&mut PortablePlan) -> R) -> R {
    let mut portable = plan.portable().clone();
    let result = edit(&mut portable);
    let originals = plan.nodes().into_iter().map(|node| (node.id, node)).collect();
    fixture_names(&mut portable.root, &originals);
    *plan = Plan::from_parts(portable, plan.native().cloned()).expect("coherent test fixture");
    result
}

/// Reuse a tree's portable measurements and identifiers in a synthetic owner fixture.
pub(crate) fn for_owner(plan: &Plan, owner: culprit_core::EngineId) -> Plan {
    fn clear_native_node_facts(node: &mut culprit_core::PlanNode) {
        node.facts = Default::default();
        node.props.clear();
        node.runtime = None;
        for child in &mut node.children {
            clear_native_node_facts(child);
        }
    }

    let mut portable = plan.portable().clone();
    portable.engine = owner;
    portable.facts = Default::default();
    portable.raw = None;
    portable.props.clear();
    portable.index_hints.clear();
    portable.insights = None;
    portable.view = None;
    clear_native_node_facts(&mut portable.root);
    Plan::new(portable).expect("portable test fixture under its selected owner")
}

/// Decode names explicitly supplied by these synthetic test cases.
pub(crate) fn relation(fixture_name: &str) -> Option<culprit_core::PlanRelationName> {
    let parts = culprit_core::sql::identifier_parts(fixture_name)?;
    let identifier = |value: &String| culprit_core::SqlIdent::new(value.as_str()).ok();
    let (catalog, schema, relation) = match parts.as_slice() {
        [catalog, schema, relation] => (identifier(catalog), identifier(schema), identifier(relation)?),
        [schema, relation] => (None, identifier(schema), identifier(relation)?),
        [relation] => (None, None, identifier(relation)?),
        _ => return None,
    };
    Some(culprit_core::PlanRelationName { catalog, schema, relation })
}

/// Keep deliberately edited synthetic labels and their typed fixture names in step.
fn fixture_names(
    node: &mut culprit_core::PlanNode,
    original: &std::collections::BTreeMap<u32, &culprit_core::PlanNode>,
) {
    let old = original.get(&node.id);
    if old.is_none_or(|old| node.object != old.object && node.names.relation == old.names.relation) {
        node.names.relation = node.object.as_deref().and_then(relation);
    }
    if old.is_none_or(|old| node.index != old.index && node.names.index == old.names.index) {
        node.names.index = node.index.as_deref().and_then(|index| {
            let parts = culprit_core::sql::identifier_parts(index)?;
            culprit_core::SqlIdent::new(parts.last()?.as_str()).ok()
        });
    }
    if node.names.alias.is_none() {
        node.names.alias =
            node.facts().table_alias.as_deref().and_then(|alias| culprit_core::SqlIdent::new(alias).ok());
    }
    for child in &mut node.children {
        fixture_names(child, original);
    }
}

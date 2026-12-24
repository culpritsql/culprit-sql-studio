//! What MySQL's catalog adds to a plan: the columns of the keys that the plan only names as possible.

use culprit_check_kit::plan_catalog::{CatalogIndexes, PlanCatalog, display_columns};
use culprit_model::{
    PlanPolicy,
    plan::{PlanIndexColumns, PlanNode, PortablePlan},
};

const POSSIBLE_KEY_COLUMNS: &str = "possible_keys_columns";

pub fn complete(plan: &mut PortablePlan, _: PlanPolicy, catalog: &PlanCatalog<'_>) {
    mark_keys(&mut plan.root, catalog.indexes);
}

/// The catalog must identify every possible key unambiguously before a filter on a leading column can be
/// distinguished from an unrelated join.
fn mark_keys(n: &mut PlanNode, indexes: &CatalogIndexes<'_>) {
    n.facts_mut().possible_index_columns = None;
    n.props.remove(POSSIBLE_KEY_COLUMNS);
    if let Some(object) = n.names.relation.as_ref() {
        let described: Option<Vec<PlanIndexColumns>> = n
            .facts()
            .possible_index_names
            .iter()
            .map(|key| {
                let index = indexes.unique(key, Some(object), true)?;
                Some(PlanIndexColumns {
                    name: key.clone(),
                    hash_columns: None,
                    columns: index.columns.iter().map(|column| (*column).to_string()).collect(),
                })
            })
            .collect();
        if let Some(described) = described.filter(|v| !v.is_empty()) {
            n.props.insert(POSSIBLE_KEY_COLUMNS.into(), display_columns(&described));
            n.facts_mut().possible_index_columns = Some(described);
        }
    }
    for child in &mut n.children {
        mark_keys(child, indexes);
    }
}

use culprit_check_kit::plan_catalog::{CatalogColumn, CatalogIndex, CatalogIndexes, PlanCatalog};
use culprit_model::plan::PortablePlan;
use culprit_portable_roster::BuiltinPlan as Plan;

/// Build a new checked pair when a synthetic fixture changes its owner or tree.
pub(crate) fn edit<R>(plan: &mut Plan, edit: impl FnOnce(&mut PortablePlan) -> R) -> R {
    let mut portable = plan.portable().clone();
    let result = edit(&mut portable);
    let originals = plan.nodes().into_iter().map(|node| (node.id, node)).collect();
    fixture_names(&mut portable.root, &originals);
    let native = (portable.engine == plan.engine).then(|| plan.native().cloned()).flatten();
    *plan = Plan::from_parts(portable, native).expect("coherent test fixture");
    result
}

/// The ClickHouse plan of the Plans demo. ClickHouse's own demo workload has no captured plan.
pub(crate) fn clickhouse_sample() -> Plan {
    let samples: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/plan-samples.json")).unwrap();
    let mut plans = samples.as_array().unwrap().iter().flat_map(|group| group["plans"].as_array().unwrap());
    serde_json::from_value(plans.find(|plan| plan["engine"] == "clickhouse").unwrap().clone()).unwrap()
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
    node: &mut culprit_model::plan::PlanNode,
    original: &std::collections::BTreeMap<u32, &culprit_model::plan::PlanNode>,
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
    if old.is_none_or(|old| node.facts().table_alias != old.facts().table_alias && node.names.alias == old.names.alias)
    {
        node.names.alias =
            node.facts().table_alias.as_deref().and_then(|alias| culprit_model::SqlIdent::new(alias).ok());
    }
    for child in &mut node.children {
        fixture_names(child, original);
    }
}

pub(crate) fn set_names(root: &mut culprit_model::plan::PlanNode) {
    fixture_names(root, &std::collections::BTreeMap::new());
}

/// Set the requested values on a real admitted snapshot before projecting its catalog onto the plan.
pub(super) fn mark_parallel_settings(plan: &mut Plan, owner: &culprit_model::EngineId, settings: &[(&str, String)]) {
    use culprit_core::SnapshotDraft;
    use culprit_plans::insights::{COST_THRESHOLD, DATABASE_MAXDOP, SERVER_MAXDOP};
    use culprit_portable_roster::engine_ids;
    let json = if owner == &engine_ids::MSSQL {
        include_str!("../../../../fixtures/mssql-demo.json")
    } else {
        assert_eq!(owner, &engine_ids::POSTGRES);
        include_str!("../../../../fixtures/postgres-demo.json")
    };
    let mut snapshot: SnapshotDraft = serde_json::from_str(json).unwrap();
    snapshot.settings = settings
        .iter()
        .map(|(key, value)| {
            let (name, scope) = match *key {
                COST_THRESHOLD => ("cost threshold for parallelism", "server"),
                DATABASE_MAXDOP => ("MAXDOP", "database"),
                SERVER_MAXDOP => ("max degree of parallelism", "server"),
                _ => panic!("unknown setting {key}"),
            };
            culprit_model::catalog::Setting {
                name: name.into(),
                value: value.clone(),
                default_value: None,
                scope: scope.into(),
            }
        })
        .collect();
    let rows = &mut snapshot.workload.as_mut().unwrap().queries;
    rows.truncate(1);
    rows[0].plan = Some(plan.clone());
    rows[0].text = plan.statement.clone().unwrap_or_default();
    let checked = crate::fixture_admission::admit_snapshot(&snapshot);
    let mut projection = culprit_core::analysis::plan_catalog::mark_snapshot_in(checked).unwrap();
    if plan.engine_id() == owner {
        *plan = projection.remove(0).expect("fixture carries a plan");
    } else {
        // A foreign catalog can annotate table availability, but cannot stamp owner-specific settings.
        let projected = projection[0].as_ref().unwrap();
        assert_eq!(projected.facts().server_maxdop, plan.facts().server_maxdop);
        assert_eq!(projected.facts().database_maxdop, plan.facts().database_maxdop);
        assert_eq!(projected.facts().cost_threshold_for_parallelism, plan.facts().cost_threshold_for_parallelism);
    }
}

/// These conversion fixtures use explicit names in [db] or local aliases.
pub(super) fn apply_changed_columns(plan: &mut Plan, columns: &[CatalogColumn<'_>]) {
    complete(plan, "db", columns, []);
}

/// Let the plan's engine add what this catalog says about it.
pub(crate) fn complete<'a>(
    plan: &mut Plan,
    database: &'a str,
    columns: &'a [CatalogColumn<'a>],
    indexes: impl IntoIterator<Item = CatalogIndex<'a>>,
) {
    let policy = crate::fixture_admission::admit_plan(plan).policy();
    let complete = culprit_core::engines::builtin_analysis_policies().plan_for_policy(policy).complete_plan;
    let indexes = CatalogIndexes::new(database, indexes);
    plan.edit_portable(|portable| {
        complete(portable, policy, &PlanCatalog { database, columns, settings: &[], indexes: &indexes });
        Ok(())
    })
    .unwrap();
}

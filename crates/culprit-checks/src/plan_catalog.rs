//! Portable plan catalog enrichment: stamps catalog facts (changed column types, table indexes, partition parents,
//! index access methods, possible keys, and parallelism settings) onto plans without engine-specific branches.

use std::collections::HashMap;

use culprit_model::catalog::{ColumnInfo, Setting};
use culprit_model::plan::facts::{count, nonnegative};
use culprit_model::plan::{
    INDEX_KIND, NativePlanFacts, NodeKind, PlanChangedColumn, PlanIndexColumns, PlanNode, PlanRelationName, PlanWire,
    SqlIdent,
};
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{EngineId, ParallelCatalogSettings, PlanPolicy};
use culprit_plans::insights::predicates::{column_reference, convert_calls, is_column_operand, same_type};
pub use culprit_plans::insights::{
    CHANGED_SINCE_CAPTURE, COST_THRESHOLD, DATABASE_MAXDOP, LIMIT_ROWS, SERVER_MAXDOP, TABLE_GONE, TABLE_INDEXES,
};
use culprit_plans::insights::{conditions, relational_input_kind};

const STATISTICS_MAINTENANCE: &str = "Statistics maintenance";
const POSSIBLE_KEY_COLUMNS: &str = "possible_keys_columns";

/// Mark or clear the engine-declared statistics-maintenance operation and display property on a plan.
pub fn mark_statistics_maintenance<F: NativePlanFacts>(plan: &mut PlanWire<F>, operation: Option<&str>) {
    plan.facts_mut().statistics_maintenance = None;
    plan.edit_portable(|plan| {
        plan.props.remove(STATISTICS_MAINTENANCE);
        Ok(())
    })
    .expect("updating display properties preserves the paired plan");
    if let Some(operation) = operation {
        plan.facts_mut().statistics_maintenance = Some(operation.into());
        plan.edit_portable(|plan| {
            plan.props.insert(STATISTICS_MAINTENANCE.into(), operation.into());
            Ok(())
        })
        .expect("updating display properties preserves the paired plan");
    }
}

/// Stamps the server's parallelism settings ([`COST_THRESHOLD`], [`SERVER_MAXDOP`], [`DATABASE_MAXDOP`]) on a plan.
pub fn mark_parallel_settings<F: NativePlanFacts>(
    plan: &mut PlanWire<F>,
    settings_owner: &EngineId,
    settings: &[(&'static str, String)],
) {
    if &plan.engine != settings_owner {
        return;
    }
    plan.edit_portable(|plan| {
        let facts = &mut plan.facts;
        facts.cost_threshold_for_parallelism = None;
        facts.server_maxdop = None;
        facts.database_maxdop = None;
        for key in [COST_THRESHOLD, SERVER_MAXDOP, DATABASE_MAXDOP] {
            plan.props.remove(key);
        }
        for (key, value) in settings {
            let number = value.trim().parse::<f64>().ok().and_then(nonnegative);
            match *key {
                COST_THRESHOLD => plan.facts.cost_threshold_for_parallelism = number,
                SERVER_MAXDOP => plan.facts.server_maxdop = number.and_then(count),
                DATABASE_MAXDOP => plan.facts.database_maxdop = number.and_then(count),
                _ => {}
            }
            plan.props.insert((*key).to_string(), value.clone());
        }
        Ok(())
    })
    .expect("marking settings preserves the paired plan");
}

/// Facts of a catalog column used to check a captured conversion.
pub struct CatalogColumn<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub data_type: &'a str,
}

/// Facts of a catalog index used to qualify the access method and possible keys.
pub struct CatalogIndex<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub kind: &'a str,
    pub enabled: bool,
    pub columns: Vec<&'a str>,
}

/// Each table of the catalog (lower-cased `schema`, `name`) with its enabled indexes as [`TABLE_INDEXES`] writes them.
/// Empty without a catalog of indexes, which would make every table look like it has none.
#[derive(Clone)]
pub struct CatalogTable {
    pub schema: String,
    pub name: String,
    pub indexes: Vec<PlanIndexColumns>,
}

/// Catalog and statement evidence, already scoped by the caller to this presentation.
/// An empty index catalog supplies no table coverage. A listed table can have zero enabled indexes.
pub struct CatalogContext<'a> {
    pub database: &'a str,
    pub columns: &'a [CatalogColumn<'a>],
    pub tables: &'a [CatalogTable],
    pub partition_parents: &'a HashMap<(String, String), Option<PlanRelationName>>,
    pub table_kinds: &'a HashMap<String, Option<String>>,
    /// Existing node table kinds declared by the engine as preserved when no catalog override exists.
    pub preserved_table_kinds: &'a [&'a str],
    pub logical_rows: Option<&'a HashMap<String, Option<f64>>>,
    pub parallel_settings: Option<(&'a EngineId, &'a [(&'static str, String)])>,
    pub stopped: bool,
    pub check_changed_columns: bool,
}

pub fn apply_catalog_for<F: NativePlanFacts>(plan: &mut PlanWire<F>, context: CatalogContext<'_>, policy: PlanPolicy) {
    if context.check_changed_columns {
        apply_changed_columns(plan, context.columns);
    }
    plan.edit_portable(|plan| {
        mark_partitions(&mut plan.root, context.partition_parents, context.database, policy.grammar());
        mark_table_kinds(&mut plan.root, context.table_kinds, context.preserved_table_kinds);
        if let Some(rows) = context.logical_rows {
            mark_logical_rows(&mut plan.root, rows);
        }
        mark_table_indexes_for(&mut plan.root, context.tables, context.stopped, true, Some(context.database), policy);
        Ok(())
    })
    .expect("catalog enrichment preserves the paired plan");
    if let Some((settings_owner, settings)) = context.parallel_settings {
        mark_parallel_settings(plan, settings_owner, settings);
    }
}

/// Recompute catalog-backed conversion context. A qualified operand never inherits another schema's column type.
pub fn apply_changed_columns<F: NativePlanFacts>(plan: &mut PlanWire<F>, columns: &[CatalogColumn<'_>]) {
    let mut texts: Vec<String> = plan.facts().conversions.iter().map(|c| c.expression.clone()).collect();
    texts.extend(plan.nodes().into_iter().map(conditions));
    let mut changed: Vec<PlanChangedColumn> = Vec::new();
    for text in &texts {
        for (target, operand) in convert_calls(text).into_iter().filter(|(_, o)| is_column_operand(o)) {
            let Some(reference) = column_reference(plan.portable(), operand) else { continue };
            let Some(table) = reference.table.as_deref() else { continue };
            let mut candidates = columns.iter().filter(|c| {
                c.table.eq_ignore_ascii_case(table)
                    && c.name.eq_ignore_ascii_case(&reference.column)
                    && reference.schema.as_deref().is_none_or(|s| c.schema.eq_ignore_ascii_case(s))
            });
            let (Some(now), None) = (candidates.next(), candidates.next()) else { continue };
            if same_type(now.data_type, target) {
                let (Ok(schema), Ok(table), Ok(column)) =
                    (SqlIdent::new(now.schema), SqlIdent::new(now.table), SqlIdent::new(now.name))
                else {
                    continue;
                };
                let fact =
                    PlanChangedColumn { schema: Some(schema), table, column, data_type: now.data_type.to_string() };
                if !changed.contains(&fact) {
                    changed.push(fact);
                }
            }
        }
    }
    plan.edit_portable(|plan| {
        plan.props.remove(CHANGED_SINCE_CAPTURE);
        if !changed.is_empty() {
            plan.props.insert(
                CHANGED_SINCE_CAPTURE.into(),
                changed
                    .iter()
                    .map(|c| format!("{}.{} {}", c.table.as_str(), c.column.as_str(), c.data_type))
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
        }
        plan.facts.changed_columns = changed;
        Ok(())
    })
    .expect("recording catalog columns preserves the paired plan");
}

pub fn mark_logical_rows(node: &mut PlanNode, rows: &HashMap<String, Option<f64>>) {
    node.table_rows = node.object.as_deref().and_then(|object| rows.get(object)).copied().flatten();
    for child in &mut node.children {
        mark_logical_rows(child, rows);
    }
}

pub fn mark_table_kinds(node: &mut PlanNode, kinds: &HashMap<String, Option<String>>, preserved_table_kinds: &[&str]) {
    let preserved =
        node.facts().table_kind.as_deref().filter(|kind| preserved_table_kinds.contains(kind)).map(str::to_owned);
    node.facts_mut().table_kind =
        node.object.as_ref().and_then(|name| kinds.get(name)).cloned().flatten().or(preserved);
    for child in &mut node.children {
        mark_table_kinds(child, kinds, preserved_table_kinds);
    }
}

pub fn mark_partitions(
    node: &mut PlanNode,
    parents: &HashMap<(String, String), Option<PlanRelationName>>,
    database: &str,
    grammar: &culprit_model::GrammarProfile,
) {
    node.names.partition_parent = node.names.relation.as_ref().and_then(|name| {
        let schema = name.schema.as_ref()?.as_str();
        if name.catalog.as_ref().is_some_and(|catalog| catalog.as_str() != database) {
            return None;
        }
        parents.get(&(schema.to_owned(), name.relation.as_str().to_owned()))?.clone()
    });
    node.props.remove("Partition Of");
    if let Some(parent) = &node.names.partition_parent {
        node.props.insert("Partition Of".into(), culprit_plans::insights::relation_label_for_grammar(parent, grammar));
    }
    for child in &mut node.children {
        mark_partitions(child, parents, database, grammar);
    }
}

/// Marks every scan of a table with the indexes the catalog lists on it ([`TABLE_INDEXES`]), where the scan's object
/// names one table of the catalog: by its schema when the plan says it, else by a name only one schema has. In the plan
/// of a statement that stopped running (`stopped`), an operator on a table the catalog lists in no schema is marked
/// [`TABLE_GONE`]; not one the plan names without a schema or a derived table.
pub fn mark_table_indexes_for(
    n: &mut PlanNode,
    tables: &[CatalogTable],
    stopped: bool,
    keep_native_keys: bool,
    database: Option<&str>,
    policy: PlanPolicy,
) {
    n.facts_mut().table_indexes = None;
    n.facts_mut().table_missing = None;
    n.props.remove(TABLE_INDEXES);
    n.props.remove(TABLE_GONE);
    if let Some(name) = n.advice_relation(policy.plan).filter(|name| {
        name.catalog.as_ref().is_none_or(|part| Some(part.as_str()) == database)
            && relational_input_kind(n).is_none()
            && !tables.is_empty()
    }) {
        let object = culprit_plans::insights::relation_label_for_grammar(name, policy.grammar());
        let mut candidates = tables.iter().filter(|table| typed_catalog_match(name, &table.schema, &table.name));
        let first = candidates.next();
        if let (Some(table), None) = (first, candidates.next()) {
            if n.kind == NodeKind::Scan {
                let mut indexes = table.indexes.clone();
                if !keep_native_keys {
                    indexes.iter_mut().for_each(|index| index.hash_columns = None);
                }
                n.props.insert(
                    TABLE_INDEXES.into(),
                    indexes
                        .iter()
                        .map(|i| format!("{}={}", i.name, i.columns.join(",")))
                        .collect::<Vec<_>>()
                        .join("\n"),
                );
                n.facts_mut().table_indexes = Some(indexes);
            }
        } else if first.is_none()
            && stopped
            && name.schema.is_some()
            && name.catalog.is_none()
            && !object.starts_with('<')
            && !policy.is_system_object(&object)
        {
            n.facts_mut().table_missing = Some(object.clone());
            n.props.insert(TABLE_GONE.into(), object);
        }
    }
    for child in &mut n.children {
        mark_table_indexes_for(child, tables, stopped, keep_native_keys, database, policy);
    }
}

/// Name each possible key with its key columns from the catalog, so an index on the filtered column can be told from
/// one on the join column when the plan rule reads the resulting column facts.
/// A key the catalog doesn't show, or shows on two tables of that name, leaves the scan unmarked.
pub fn apply_possible_keys<F: NativePlanFacts>(plan: &mut PlanWire<F>, indexes: &[CatalogIndex<'_>]) {
    fn walk(n: &mut PlanNode, indexes: &[CatalogIndex<'_>]) {
        n.facts_mut().possible_index_columns = None;
        n.props.remove(POSSIBLE_KEY_COLUMNS);
        if let Some(object) = n.names.relation.as_ref() {
            let described: Option<Vec<PlanIndexColumns>> = n
                .facts()
                .possible_index_names
                .iter()
                .map(|key| {
                    let mut found = indexes.iter().filter(|i| {
                        i.enabled && i.name.eq_ignore_ascii_case(key) && typed_catalog_match(object, i.schema, i.table)
                    });
                    let (Some(index), None) = (found.next(), found.next()) else { return None };
                    Some(PlanIndexColumns {
                        name: key.clone(),
                        hash_columns: None,
                        columns: index.columns.iter().map(|column| (*column).to_string()).collect(),
                    })
                })
                .collect();
            if let Some(described) = described.filter(|v| !v.is_empty()) {
                n.props.insert(
                    POSSIBLE_KEY_COLUMNS.into(),
                    described
                        .iter()
                        .map(|i| format!("{}={}", i.name, i.columns.join(",")))
                        .collect::<Vec<_>>()
                        .join("\n"),
                );
                n.facts_mut().possible_index_columns = Some(described);
            }
        }
        for child in &mut n.children {
            walk(child, indexes);
        }
    }
    plan.edit_portable(|plan| {
        walk(&mut plan.root, indexes);
        Ok(())
    })
    .expect("marking index keys preserves the paired plan");
}

pub fn apply_index_methods(node: &mut PlanNode, indexes: &[CatalogIndex<'_>]) {
    mark_index_kinds(node, indexes, None);
}

fn mark_index_kinds(n: &mut PlanNode, indexes: &[CatalogIndex<'_>], bitmap_table: Option<&PlanRelationName>) {
    n.facts_mut().index_method = None;
    n.props.remove(INDEX_KIND);
    let object = n.names.relation.as_ref().or(bitmap_table);
    if let Some(index_name) = n.names.index.as_ref().map(SqlIdent::as_str) {
        let mut found = indexes.iter().filter(|i| {
            i.name.eq_ignore_ascii_case(index_name) && object.is_none_or(|o| typed_catalog_match(o, i.schema, i.table))
        });
        if let (Some(index), None) = (found.next(), found.next())
            && !index.kind.is_empty()
        {
            n.facts_mut().index_method = Some(index.kind.to_ascii_lowercase());
            n.props.insert(INDEX_KIND.into(), index.kind.to_ascii_lowercase());
        }
    }
    let object = n.names.relation.as_ref().or(bitmap_table);
    let inherited = (n.facts().bitmap_operation.is_some()
        || (n.kind == NodeKind::Lookup && n.names.relation.is_some()))
    .then_some(object)
    .flatten();
    for child in &mut n.children {
        mark_index_kinds(child, indexes, inherited);
    }
}

pub fn typed_catalog_match(name: &PlanRelationName, schema: &str, table: &str) -> bool {
    name.relation.as_str().eq_ignore_ascii_case(table)
        && name.schema.as_ref().is_none_or(|part| part.as_str().eq_ignore_ascii_case(schema))
}

/// A missing table claim also requires a full day since the statement last ran.
pub fn stopped_for_catalog<P, C, V, W>(
    workload: &Workload<P, C, V, W>,
    query: &QueryStat<P, C, V, W>,
    complete: bool,
) -> bool {
    const CATALOG_SILENCE_SECONDS: f64 = 86_400.0;
    culprit_check_kit::evidence::query_stopped(workload, query, complete)
        .is_some_and(|(seconds, _)| seconds >= CATALOG_SILENCE_SECONDS)
}

pub fn catalog_columns(columns: &[ColumnInfo]) -> Vec<CatalogColumn<'_>> {
    columns
        .iter()
        .map(|column| CatalogColumn {
            schema: &column.schema,
            table: &column.table,
            name: &column.name,
            data_type: &column.data_type,
        })
        .collect()
}

pub fn parallel_settings(settings: &[Setting], names: ParallelCatalogSettings) -> Vec<(&'static str, String)> {
    let setting = |name: &str, scope: &str| {
        settings
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name) && s.scope.eq_ignore_ascii_case(scope))
            .map(|s| s.value.trim().to_string())
            .filter(|v| v.parse::<f64>().is_ok())
    };
    [
        (COST_THRESHOLD, setting(names.cost_threshold, "server")),
        (SERVER_MAXDOP, setting(names.server_max_degree, "server")),
        (DATABASE_MAXDOP, setting(names.database_max_degree, "database")),
    ]
    .into_iter()
    .filter_map(|(key, value)| Some((key, value?)))
    .collect()
}

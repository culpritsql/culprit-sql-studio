//! Plan enrichment boundary: stamps catalog facts (changed column types, table indexes, partition parents, index
//! access methods, MySQL possible keys, and SQL Server parallelism settings) onto plans.

#[cfg(feature = "telemetry")]
use std::collections::HashMap;

use culprit_core::model::Engine;
#[cfg(any(test, feature = "telemetry"))]
use culprit_core::plan::NodeKind;
use culprit_core::plan::{Plan, PlanNode};
use culprit_core::sql::identifier_parts;

#[cfg(any(test, feature = "telemetry"))]
use super::is_engine_system_object;
use super::predicates::{column_reference, convert_calls, is_column_operand, same_type};
#[cfg(any(test, feature = "telemetry"))]
use super::relational_input_kind;
use super::statistics_note;
use super::{conditions, table_leaf};

const STATISTICS_MAINTENANCE: &str = "Statistics maintenance";

/// Plan prop: columns this plan converts that the catalog says already have the type it converts them to, one
/// `table.column type` a line. The plan was captured before they changed: Query Store keeps a plan's first XML when a
/// recompile after the schema change keeps the plan's shape, so its text can describe types the table no longer has.
pub const CHANGED_SINCE_CAPTURE: &str = "Columns changed since capture";

/// The row count a statement's LIMIT asked for, on a plan whose statement text keeps a placeholder for it (MySQL's
/// digest `LIMIT ?`): a provider that planned a sample with its values records the sample's count here, so rows
/// returned under the LIMIT can be weighed against it.
pub const LIMIT_ROWS: &str = "LIMIT rows (sample)";

/// Where [`mark_table_indexes`] keeps the indexes the catalog lists on the table a scan reads: `name=col,col` per index,
/// one per line, empty when it has none. Absent where the snapshot doesn't say (no catalog, or a name it can't place).
pub const TABLE_INDEXES: &str = "Indexes on the table (catalog)";

/// The SQL Server settings that decide whether a plan can go parallel, as the snapshot read them, stamped on each of
/// its plans: the server's cost threshold for parallelism, and MAXDOP for the server and for the database (0: as many
/// CPUs as there are).
pub const COST_THRESHOLD: &str = "Cost threshold for parallelism (server, now)";
pub const SERVER_MAXDOP: &str = "Max degree of parallelism (server, now)";
pub const DATABASE_MAXDOP: &str = "MAXDOP (database, now)";

/// Where [`mark_table_indexes`] marks an operator whose table the catalog no longer lists in any schema: it was dropped
/// or renamed since the plan was captured, so there is nothing to index.
pub const TABLE_GONE: &str = "Table not in the catalog";

/// Where [`mark_possible_keys`] keeps each possible key's columns: `name=col,col` per key, one per line.
const POSSIBLE_KEY_COLUMNS: &str = "possible_keys_columns";

pub(super) fn updates_statistics(plan: &Plan) -> bool {
    plan.engine == Engine::Mssql
        && (plan.facts().statistics_maintenance.is_some()
            || plan.statement.as_deref().is_some_and(|s| maintains_statistics(plan.engine, s)))
}

/// The recorded operation is authoritative when SQL Server captures its internal SELECT/sort instead of the
/// enclosing UPDATE STATISTICS. A user SELECT with a similar shape establishes no maintenance operation.
pub fn statistics_maintenance_note(engine: Engine, statement: &str) -> Option<String> {
    maintains_statistics(engine, statement).then(statistics_note)
}

/// Whether `statement` is SQL Server's UPDATE STATISTICS: the one test behind [`statistics_maintenance_note`].
fn maintains_statistics(engine: Engine, statement: &str) -> bool {
    engine == Engine::Mssql && culprit_core::sql::mssql_statistics_target(statement).is_some()
}

pub fn mark_query(plan: &mut Plan, statement: &str) {
    let owner = plan.engine;
    mark_query_for(plan, statement, owner);
}

/// Mark a statement under the admitted owner of the plan it describes.
/// Transitional saved entry retained for callers still moving to checked inputs.
#[doc(hidden)]
pub fn mark_query_in(plan: &mut Plan, statement: &str, policy: culprit_core::PlanPolicy) -> culprit_core::Result<()> {
    let owner = culprit_core::engines::PlanView::open(plan, policy)?.id();
    mark_query_for(plan, statement, owner);
    Ok(())
}

fn mark_query_for(plan: &mut Plan, statement: &str, owner: Engine) {
    plan.facts_mut().statistics_maintenance = None;
    plan.props.remove(STATISTICS_MAINTENANCE);
    if maintains_statistics(owner, statement) {
        plan.facts_mut().statistics_maintenance = Some("UPDATE STATISTICS".into());
        plan.props.insert(STATISTICS_MAINTENANCE.into(), "UPDATE STATISTICS".into());
    }
}

/// Stamps the server's parallelism settings ([`COST_THRESHOLD`], [`SERVER_MAXDOP`], [`DATABASE_MAXDOP`]) on a plan.
#[cfg(any(test, feature = "telemetry"))]
pub(crate) fn mark_parallel_settings(plan: &mut Plan, settings_owner: Engine, settings: &[(&'static str, String)]) {
    if plan.engine != settings_owner {
        return;
    }
    use culprit_core::plan_facts::{count, nonnegative};
    let facts = plan.facts_mut();
    facts.cost_threshold_for_parallelism = None;
    facts.server_maxdop = None;
    facts.database_maxdop = None;
    for key in [COST_THRESHOLD, SERVER_MAXDOP, DATABASE_MAXDOP] {
        plan.props.remove(key);
    }
    for (key, value) in settings {
        let number = value.trim().parse::<f64>().ok().and_then(nonnegative);
        match *key {
            COST_THRESHOLD => plan.facts_mut().cost_threshold_for_parallelism = number,
            SERVER_MAXDOP => plan.facts_mut().server_maxdop = number.and_then(count),
            DATABASE_MAXDOP => plan.facts_mut().database_maxdop = number.and_then(count),
            _ => {}
        }
        plan.props.insert((*key).to_string(), value.clone());
    }
}

/// Match a name to one catalog candidate. Callers must reject multiple matches: an unqualified name does not
/// establish a schema, and an unquoted display name can be ambiguous when identifiers themselves contain dots.
pub fn catalog_table_matches(object: &str, schema: &str, table: &str) -> bool {
    if object.eq_ignore_ascii_case(&format!("{schema}.{table}")) || object.eq_ignore_ascii_case(table) {
        return true;
    }
    let Some(parts) = identifier_parts(object) else { return false };
    match parts.as_slice() {
        [name] => name.eq_ignore_ascii_case(table),
        [s, name] => s.eq_ignore_ascii_case(schema) && name.eq_ignore_ascii_case(table),
        _ => false,
    }
}

pub(super) fn table_indexes(n: &PlanNode) -> Option<Vec<culprit_core::PlanIndexColumns>> {
    n.facts().table_indexes.clone()
}

#[cfg(feature = "telemetry")]
mod snapshot;
#[cfg(feature = "telemetry")]
pub use snapshot::{
    mark_changed_columns, mark_plan, mark_plan_in, mark_possible_keys, mark_report_plan_in, mark_snapshot,
    mark_snapshot_in, mark_snapshot_index_kinds, mark_snapshot_keys, mark_snapshot_keys_in,
};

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

/// Catalog and statement evidence, already scoped by the caller to this presentation.
/// An empty index catalog supplies no table coverage. A listed table can have zero enabled indexes.
#[cfg(feature = "telemetry")]
struct CatalogContext<'a> {
    pub columns: &'a [CatalogColumn<'a>],
    pub tables: &'a [CatalogTable],
    pub partition_parents: &'a HashMap<String, Option<String>>,
    pub table_kinds: &'a HashMap<String, Option<String>>,
    pub logical_rows: Option<&'a HashMap<String, Option<f64>>>,
    pub parallel_settings: Option<(Engine, &'a [(&'static str, String)])>,
    pub stopped: bool,
}

#[cfg(feature = "telemetry")]
fn apply_catalog_for(
    plan: &mut Plan,
    context: CatalogContext<'_>,
    owner: Engine,
    is_system_object: impl Fn(&str) -> bool + Copy,
) {
    apply_changed_columns_for(plan, context.columns, owner);
    mark_partitions(&mut plan.root, context.partition_parents);
    mark_table_kinds(&mut plan.root, context.table_kinds);
    if let Some(rows) = context.logical_rows {
        mark_logical_rows(&mut plan.root, rows);
    }
    mark_table_indexes_for(&mut plan.root, context.tables, context.stopped, true, is_system_object);
    if let Some((settings_owner, settings)) = context.parallel_settings {
        mark_parallel_settings(plan, settings_owner, settings);
    }
}

/// Recompute catalog-backed conversion context. A qualified operand never inherits another schema's column type.
pub fn apply_changed_columns(plan: &mut Plan, columns: &[CatalogColumn<'_>]) {
    let owner = plan.engine;
    apply_changed_columns_for(plan, columns, owner);
}

fn apply_changed_columns_for(plan: &mut Plan, columns: &[CatalogColumn<'_>], owner: Engine) {
    if owner != Engine::Mssql {
        return;
    }
    let mut texts: Vec<String> = plan.facts().conversions.iter().map(|c| c.expression.clone()).collect();
    texts.extend(plan.nodes().into_iter().map(conditions));
    let mut changed: Vec<culprit_core::PlanChangedColumn> = Vec::new();
    for text in &texts {
        for (target, operand) in convert_calls(text).into_iter().filter(|(_, o)| is_column_operand(o)) {
            let Some(reference) = column_reference(plan, operand) else { continue };
            let Some(table) = reference.table.as_deref() else { continue };
            let mut candidates = columns.iter().filter(|c| {
                c.table.eq_ignore_ascii_case(table)
                    && c.name.eq_ignore_ascii_case(&reference.column)
                    && reference.schema.as_deref().is_none_or(|s| c.schema.eq_ignore_ascii_case(s))
            });
            let (Some(now), None) = (candidates.next(), candidates.next()) else { continue };
            if same_type(now.data_type, target) {
                let fact = culprit_core::PlanChangedColumn {
                    schema: Some(now.schema.to_string()),
                    table: now.table.to_string(),
                    column: now.name.to_string(),
                    data_type: now.data_type.to_string(),
                };
                if !changed.contains(&fact) {
                    changed.push(fact);
                }
            }
        }
    }
    plan.props.remove(CHANGED_SINCE_CAPTURE);
    if !changed.is_empty() {
        plan.props.insert(
            CHANGED_SINCE_CAPTURE.into(),
            changed.iter().map(|c| format!("{}.{} {}", c.table, c.column, c.data_type)).collect::<Vec<_>>().join("\n"),
        );
    }
    plan.facts_mut().changed_columns = changed;
}

#[cfg(feature = "telemetry")]
fn mark_logical_rows(node: &mut PlanNode, rows: &HashMap<String, Option<f64>>) {
    node.table_rows = node.object.as_deref().and_then(|object| rows.get(object)).copied().flatten();
    for child in &mut node.children {
        mark_logical_rows(child, rows);
    }
}

#[cfg(feature = "telemetry")]
fn mark_table_kinds(node: &mut PlanNode, kinds: &HashMap<String, Option<String>>) {
    let unresolved = node.facts().table_kind.as_deref() == Some("timescale-unresolved");
    node.facts_mut().table_kind = node
        .object
        .as_ref()
        .and_then(|name| kinds.get(name))
        .cloned()
        .flatten()
        .or_else(|| unresolved.then(|| "timescale-unresolved".into()));
    for child in &mut node.children {
        mark_table_kinds(child, kinds);
    }
}

#[cfg(feature = "telemetry")]
fn mark_partitions(node: &mut PlanNode, parents: &HashMap<String, Option<String>>) {
    node.facts_mut().partition_parent = None;
    node.props.remove("Partition Of");
    if let Some(parent) = node.object.as_deref().and_then(|name| parents.get(name)).and_then(Option::as_ref) {
        node.facts_mut().partition_parent = Some(parent.clone());
        node.props.insert("Partition Of".into(), parent.clone());
    }
    for child in &mut node.children {
        mark_partitions(child, parents);
    }
}

/// Each table of the catalog (lower-cased `schema`, `name`) with its enabled indexes as [`TABLE_INDEXES`] writes them.
/// Empty without a catalog of indexes, which would make every table look like it has none.
#[derive(Clone)]
pub struct CatalogTable {
    pub schema: String,
    pub name: String,
    pub indexes: Vec<culprit_core::PlanIndexColumns>,
}

/// Marks every scan of a table with the indexes the catalog lists on it ([`TABLE_INDEXES`]), where the scan's object
/// names one table of the catalog: by its schema when the plan says it, else by a name only one schema has. In the plan
/// of a statement that stopped running (`stopped`), an operator on a table the catalog lists in no schema is marked
/// [`TABLE_GONE`]; not one the plan names without a schema (SQLite names a table by its alias) or a derived table.
#[cfg(test)]
pub fn mark_table_indexes(engine: Engine, n: &mut PlanNode, tables: &[CatalogTable], stopped: bool) {
    mark_table_indexes_for(n, tables, stopped, true, |object| is_engine_system_object(engine, object));
}

#[cfg(any(test, feature = "telemetry"))]
fn mark_table_indexes_for(
    n: &mut PlanNode,
    tables: &[CatalogTable],
    stopped: bool,
    keep_native_keys: bool,
    is_system_object: impl Fn(&str) -> bool + Copy,
) {
    n.facts_mut().table_indexes = None;
    n.facts_mut().table_missing = None;
    n.props.remove(TABLE_INDEXES);
    n.props.remove(TABLE_GONE);
    let object = if n.facts().table_kind.as_deref() == Some("timescale-chunk") {
        n.facts().partition_parent.clone()
    } else {
        n.object.clone()
    };
    if let Some(object) = object.filter(|_| relational_input_kind(n).is_none() && !tables.is_empty()) {
        let mut candidates = tables.iter().filter(|t| catalog_table_matches(&object, &t.schema, &t.name));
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
            && identifier_parts(&object).is_some_and(|p| p.len() == 2)
            && !object.starts_with('<')
            && !is_system_object(&object)
        {
            n.facts_mut().table_missing = Some(object.clone());
            n.props.insert(TABLE_GONE.into(), object);
        }
    }
    for child in &mut n.children {
        mark_table_indexes_for(child, tables, stopped, keep_native_keys, is_system_object);
    }
}

/// MySQL names a scan's possible keys without their columns. Name each with its key columns from the catalog, so an
/// index on the filtered column can be told from one on the join column ([`super::predicates::possible_keys_for_filter`]).
/// A key the catalog doesn't show, or shows on two tables of that name, leaves the scan unmarked.
pub fn apply_possible_keys(plan: &mut Plan, indexes: &[CatalogIndex<'_>]) {
    let owner = plan.engine;
    apply_possible_keys_for(plan, indexes, owner);
}

fn apply_possible_keys_for(plan: &mut Plan, indexes: &[CatalogIndex<'_>], owner: Engine) {
    if owner != Engine::Mysql {
        return;
    }
    fn walk(n: &mut PlanNode, indexes: &[CatalogIndex<'_>]) {
        n.facts_mut().possible_index_columns = None;
        n.props.remove(POSSIBLE_KEY_COLUMNS);
        if let Some(object) = n.object.clone() {
            let described: Option<Vec<culprit_core::PlanIndexColumns>> = n
                .facts()
                .possible_index_names
                .iter()
                .map(|key| {
                    let mut found = indexes.iter().filter(|i| {
                        i.enabled
                            && i.name.eq_ignore_ascii_case(key)
                            && catalog_table_matches(&object, i.schema, i.table)
                    });
                    let (Some(index), None) = (found.next(), found.next()) else { return None };
                    Some(culprit_core::PlanIndexColumns {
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
    walk(&mut plan.root, indexes);
}

pub fn apply_index_methods(node: &mut PlanNode, indexes: &[CatalogIndex<'_>]) {
    mark_index_kinds(node, indexes, None);
}

fn mark_index_kinds(n: &mut PlanNode, indexes: &[CatalogIndex<'_>], bitmap_table: Option<&str>) {
    n.facts_mut().index_method = None;
    n.props.remove(culprit_core::plan::INDEX_KIND);
    let object = n.object.as_deref().or(bitmap_table);
    if let Some(index_name) = n.index.as_deref() {
        let index_name = table_leaf(index_name);
        let mut found = indexes.iter().filter(|i| {
            i.name.eq_ignore_ascii_case(&index_name)
                && object.is_none_or(|o| catalog_table_matches(o, i.schema, i.table))
        });
        if let (Some(index), None) = (found.next(), found.next())
            && !index.kind.is_empty()
        {
            n.facts_mut().index_method = Some(index.kind.to_ascii_lowercase());
            n.props.insert(culprit_core::plan::INDEX_KIND.into(), index.kind.to_ascii_lowercase());
        }
    }
    let object = n.object.clone().or_else(|| bitmap_table.map(str::to_string));
    let inherited =
        matches!(n.op.as_str(), "Bitmap Heap Scan" | "BitmapAnd" | "BitmapOr").then_some(object.as_deref()).flatten();
    for child in &mut n.children {
        mark_index_kinds(child, indexes, inherited);
    }
}

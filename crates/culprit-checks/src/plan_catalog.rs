//! Portable plan catalog enrichment: stamps catalog facts (changed column types, table indexes, partition parents,
//! index access methods, possible keys, and parallelism settings) onto plans without engine-specific branches.

pub mod observations;

use culprit_check_kit::engine_policy::AnalysisPolicies;
use culprit_model::PlanPolicy;
use std::collections::HashMap;

use culprit_model::catalog::{ColumnInfo, Setting};
use culprit_model::plan::facts::{count, nonnegative};
use culprit_model::plan::{
    INDEX_KIND, NodeKind, PlanChangedColumn, PlanIndexColumns, PlanNode, PlanRelationName, PortablePlan, SqlIdent,
};
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{EngineId, ParallelCatalogSettings};
use culprit_plans::insights::conditions;
use culprit_plans::insights::predicates::{column_reference_in, convert_calls, is_column_operand_in};
pub use culprit_plans::insights::{
    CHANGED_SINCE_CAPTURE, COST_THRESHOLD, DATABASE_MAXDOP, LIMIT_ROWS, SERVER_MAXDOP, TABLE_GONE, TABLE_INDEXES,
};

const STATISTICS_MAINTENANCE: &str = "Statistics maintenance";
const POSSIBLE_KEY_COLUMNS: &str = "possible_keys_columns";

/// The recorded operation is authoritative when an engine captures its internal scan/sort instead of the
/// enclosing statistics-maintenance statement. A user SELECT with a similar shape establishes no maintenance operation.
pub fn statistics_maintenance_note(
    policy: culprit_model::PlanPolicy,
    statement: &str,
    policies: &AnalysisPolicies,
) -> Option<String> {
    policies
        .plan_for_policy(policy)
        .statistics_maintenance_operation(statement)
        .map(|_| culprit_model::t!("insight.note.statistics_maintenance"))
}

/// Mark the statement under the admitted owner and the caller’s analysis policy registry.
pub fn mark_query_with<F: culprit_model::plan::NativePlanFacts>(
    plan: &mut culprit_model::plan::PlanWire<F>,
    statement: &str,
    policy: culprit_model::PlanPolicy,
    policies: &AnalysisPolicies,
) -> culprit_model::error::Result<()> {
    let _ = culprit_model::engine_access::PlanView::open(plan, policy)?;
    plan.edit_portable(|plan| {
        mark_statistics_maintenance(plan, statement, policy, policies);
        Ok(())
    })
}

/// Mark or clear the engine-declared statistics-maintenance operation and display property on a plan.
pub fn mark_statistics_maintenance(
    plan: &mut PortablePlan,
    statement: &str,
    policy: PlanPolicy,
    policies: &AnalysisPolicies,
) {
    if &plan.engine != policy.id {
        return;
    }
    let operation = policies.plan_for_policy(policy).statistics_maintenance_operation(statement);
    plan.facts.statistics_maintenance = operation.map(str::to_owned);
    plan.props.remove(STATISTICS_MAINTENANCE);
    if let Some(operation) = operation {
        plan.props.insert(STATISTICS_MAINTENANCE.into(), operation.into());
    }
}

/// Stamps the server's parallelism settings ([`COST_THRESHOLD`], [`SERVER_MAXDOP`], [`DATABASE_MAXDOP`]) on a plan.
fn mark_parallel_settings(plan: &mut PortablePlan, settings_owner: &EngineId, settings: &[(&'static str, String)]) {
    if &plan.engine != settings_owner {
        return;
    }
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
}

/// Facts of a catalog column used to check a captured conversion.
pub struct CatalogColumn<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub data_type: &'a str,
}

/// Facts of a catalog index used to qualify the access method and possible keys.
#[derive(Clone)]
pub struct CatalogIndex<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub kind: &'a str,
    pub enabled: bool,
    pub columns: Vec<&'a str>,
}

impl<'a> From<&'a culprit_model::catalog::IndexStat> for CatalogIndex<'a> {
    fn from(index: &'a culprit_model::catalog::IndexStat) -> Self {
        Self {
            schema: &index.schema,
            table: &index.table,
            name: &index.name,
            kind: &index.kind,
            enabled: !index.is_disabled,
            columns: index.key_names(),
        }
    }
}

/// Each table of the catalog with its enabled indexes as [`TABLE_INDEXES`] writes them.
/// Empty without a catalog of indexes, which would make every table look like it has none.
#[derive(Clone)]
pub struct CatalogTable {
    pub schema: String,
    pub name: String,
    pub indexes: Vec<PlanIndexColumns>,
}

/// Recompute catalog-backed conversion context. A qualified operand never inherits another schema's column type.
pub fn apply_changed_columns(
    plan: &mut PortablePlan,
    columns: &[CatalogColumn<'_>],
    database: &str,
    policy: PlanPolicy,
    policies: &AnalysisPolicies,
) {
    if &plan.engine != policy.id || !policies.plan_for_policy(policy).checks_changed_columns {
        return;
    }
    let dialect = policy.dialect();
    let grammar = policy.grammar();
    let mut texts: Vec<String> = plan.facts().conversions.iter().map(|c| c.expression.clone()).collect();
    texts.extend(plan.nodes().into_iter().map(conditions));
    let mut changed: Vec<PlanChangedColumn> = Vec::new();
    for text in &texts {
        for call in
            convert_calls(dialect, text).into_iter().filter(|call| is_column_operand_in(dialect, grammar, call.operand))
        {
            let (target, operand) = (call.target, call.operand);
            let Some(reference) = column_reference_in(plan, dialect, grammar, operand) else { continue };
            let Some(relation) = reference.catalog_relation().filter(|name| in_database(name, database)) else {
                continue;
            };
            let mut candidates = columns.iter().filter(|c| {
                c.table.eq_ignore_ascii_case(relation.relation.as_str())
                    && c.name.eq_ignore_ascii_case(reference.column.as_str())
                    && relation.schema.as_ref().is_none_or(|s| c.schema.eq_ignore_ascii_case(s.as_str()))
            });
            let (Some(now), None) = (candidates.next(), candidates.next()) else { continue };
            if PlanChangedColumn::same_type(now.data_type, target) {
                let (Ok(schema), Ok(table), Ok(column)) =
                    (SqlIdent::new(now.schema), SqlIdent::new(now.table), SqlIdent::new(now.name))
                else {
                    continue;
                };
                let fact = PlanChangedColumn {
                    catalog: relation.catalog.clone(),
                    schema: Some(schema),
                    table,
                    column,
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
            changed
                .iter()
                .map(|c| format!("{}.{} {}", c.table.as_str(), c.column.as_str(), c.data_type))
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    plan.facts.changed_columns = changed;
}

fn in_database(name: &PlanRelationName, database: &str) -> bool {
    name.catalog.as_ref().is_none_or(|part| part.as_str() == database)
}

/// Qualify named access methods and possible keys against the same recorded database.
pub struct CatalogIndexes<'a> {
    database: &'a str,
    by_name: HashMap<String, Vec<CatalogIndex<'a>>>,
}

impl<'a> CatalogIndexes<'a> {
    pub fn new(database: &'a str, indexes: impl IntoIterator<Item = CatalogIndex<'a>>) -> Self {
        let mut by_name = HashMap::<_, Vec<_>>::new();
        for index in indexes {
            by_name.entry(index.name.to_ascii_lowercase()).or_default().push(index);
        }
        Self { database, by_name }
    }

    fn unique(&self, key: &str, table: Option<&PlanRelationName>, enabled_only: bool) -> Option<&CatalogIndex<'a>> {
        if table.is_some_and(|name| !in_database(name, self.database)) {
            return None;
        }
        let mut candidates = self.by_name.get(&key.to_ascii_lowercase())?.iter().filter(|index| {
            (!enabled_only || index.enabled)
                && table.is_none_or(|name| {
                    name.relation.as_str().eq_ignore_ascii_case(index.table)
                        && name.schema.as_ref().is_none_or(|part| part.as_str().eq_ignore_ascii_case(index.schema))
                })
        });
        let index = candidates.next()?;
        candidates.next().is_none().then_some(index)
    }

    /// Only a named index and relation observed together establish a catalog access.
    /// A bare index name or a withheld middle qualifier cannot bind a query to a table.
    pub(crate) fn observed_index(&self, node: &PlanNode) -> Option<&CatalogIndex<'a>> {
        let relation = node.names.relation.as_ref()?;
        if relation.catalog.is_some() && relation.schema.is_none() {
            return None;
        }
        self.unique(node.names.index.as_ref()?.as_str(), Some(relation), false)
    }

    /// The catalog must identify every possible key unambiguously before a
    /// filter on a leading column can be distinguished from an unrelated join.
    pub fn apply_possible_keys(&self, plan: &mut PortablePlan, policy: PlanPolicy, policies: &AnalysisPolicies) {
        if &plan.engine != policy.id || !policies.plan_for_policy(policy).expands_possible_keys {
            return;
        }
        self.mark_keys(&mut plan.root);
    }

    fn mark_keys(&self, n: &mut PlanNode) {
        n.facts_mut().possible_index_columns = None;
        n.props.remove(POSSIBLE_KEY_COLUMNS);
        if let Some(object) = n.names.relation.as_ref() {
            let described: Option<Vec<PlanIndexColumns>> = n
                .facts()
                .possible_index_names
                .iter()
                .map(|key| {
                    let index = self.unique(key, Some(object), true)?;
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
            self.mark_keys(child);
        }
    }

    pub fn apply_index_methods(&self, node: &mut PlanNode) {
        self.mark_index_kinds(node, None);
    }

    fn mark_index_kinds(&self, n: &mut PlanNode, bitmap_table: Option<&PlanRelationName>) {
        n.facts_mut().index_method = None;
        n.props.remove(INDEX_KIND);
        let object = n.names.relation.as_ref().or(bitmap_table);
        if let Some(index_name) = n.names.index.as_ref().map(SqlIdent::as_str)
            && let Some(index) = self.unique(index_name, object, false)
            && !index.kind.is_empty()
        {
            let kind = index.kind.to_ascii_lowercase();
            n.facts_mut().index_method = Some(kind.clone());
            n.props.insert(INDEX_KIND.into(), kind);
        }
        let object = n.names.relation.as_ref().or(bitmap_table);
        let inherited = (n.facts().bitmap_operation.is_some()
            || (n.kind == NodeKind::Lookup && n.names.relation.is_some()))
        .then_some(object)
        .flatten();
        for child in &mut n.children {
            self.mark_index_kinds(child, inherited);
        }
    }
}

fn display_columns(indexes: &[PlanIndexColumns]) -> String {
    indexes.iter().map(|i| format!("{}={}", i.name, i.columns.join(","))).collect::<Vec<_>>().join("\n")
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

fn catalog_columns(columns: &[ColumnInfo]) -> Vec<CatalogColumn<'_>> {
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

fn parallel_settings(settings: &[Setting], names: ParallelCatalogSettings) -> Vec<(&'static str, String)> {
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

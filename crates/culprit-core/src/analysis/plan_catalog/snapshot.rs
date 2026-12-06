//! Project the workload and catalog facts read by the native snapshot into plan inputs.

use crate::{
    ColumnInfo, IndexStat, QueryStat, ResolvedSnapshot, SnapshotDraft as Snapshot,
    engines::{ParallelCatalogSettings, PlanCatalogNumbers, PlanView},
};
use culprit_model::format;
use culprit_portable_roster::BuiltinPlan as Plan;

use culprit_plans::insights::PlanInput;

use super::{
    COST_THRESHOLD, CatalogColumn, CatalogContext, CatalogIndex, CatalogTable, DATABASE_MAXDOP, EngineId, HashMap,
    SERVER_MAXDOP, apply_catalog_for, apply_changed_columns, apply_index_methods, apply_possible_keys,
    apply_possible_keys_for, mark_query_for, mark_table_indexes_for,
};

struct SnapshotCatalog<'a> {
    owner: EngineId,
    database: &'a str,
    columns: Vec<CatalogColumn<'a>>,
    tables: Vec<CatalogTable>,
    partitions: HashMap<(String, String), Option<crate::plan::PlanRelationName>>,
    kinds: HashMap<String, Option<String>>,
    rows: Option<HashMap<String, Option<f64>>>,
    parallel: Option<Vec<(&'static str, String)>>,
}

impl<'a> SnapshotCatalog<'a> {
    fn new(snapshot: &'a Snapshot, catalog_columns: &'a [ColumnInfo], numbers: PlanCatalogNumbers) -> Self {
        Self {
            owner: snapshot.server.engine.clone(),
            database: &snapshot.server.database,
            columns: columns(catalog_columns),
            tables: scanned_table_indexes(snapshot),
            partitions: partition_parents(&snapshot.tables),
            kinds: table_kinds(&snapshot.tables),
            rows: numbers.logical_table_row_estimates.then(|| logical_rows(&snapshot.tables)),
            parallel: numbers.parallel_settings.map(|settings| parallel_settings(snapshot, settings)),
        }
    }

    fn apply(&self, plan: &mut Plan, stopped: bool, owner: &EngineId, is_system_object: impl Fn(&str) -> bool + Copy) {
        if &self.owner != owner {
            return;
        }
        apply_catalog_for(
            plan,
            CatalogContext {
                database: self.database,
                columns: &self.columns,
                tables: &self.tables,
                partition_parents: &self.partitions,
                table_kinds: &self.kinds,
                logical_rows: self.rows.as_ref(),
                parallel_settings: self.parallel.as_deref().map(|settings| (&self.owner, settings)),
                stopped,
            },
            owner,
            is_system_object,
        );
    }

    fn apply_attached(&self, plan: &mut Plan, stopped: bool, input: PlanInput<'_>) {
        if self.owner == input.id() {
            self.apply(plan, stopped, &input.id(), |object| input.is_system_object(object));
        } else {
            // The row identifies the table catalog, but the standalone result owns only its plan's engine.
            // Retain the index column list without importing the catalog engine's native key semantics.
            plan.edit_portable(|plan| {
                mark_table_indexes_for(&mut plan.root, &self.tables, false, false, Some(self.database), |object| {
                    input.is_system_object(object)
                });
                Ok(())
            })
            .expect("marking catalog indexes preserves the paired plan");
        }
    }
}

/// Mark the plan's own statement, and use the admitted catalog when this exact plan is carried by the snapshot.
/// A detached plan has no captured database identity. Equal table names or engine IDs cannot supply that link.
pub fn mark_plan_in(view: PlanView<'_>, snapshot: ResolvedSnapshot<'_>) -> crate::Result<Plan> {
    let view = PlanView::resolve(view.wire(), snapshot.roster())?;
    let input = PlanInput::for_policy(view.wire().portable(), view.policy());
    let mut plan = view.wire().clone();
    if let Some(statement) = plan.statement.clone() {
        mark_query_for(&mut plan, &statement, &view.id());
    }
    if carries_plan(snapshot.wire(), view.wire()) {
        let wire = snapshot.wire();
        let catalog = SnapshotCatalog::new(wire, &wire.columns, snapshot.engine().plan_policy().catalog_numbers());
        catalog.apply_attached(&mut plan, false, input);
        if view.id() == snapshot.engine().id() {
            let indexes = indexes(&wire.indexes);
            apply_possible_keys_for(&mut plan, &indexes, &view.id());
            plan.edit_portable(|plan| {
                apply_index_methods(&mut plan.root, &indexes);
                Ok(())
            })
            .expect("marking index methods preserves the paired plan");
        }
    }
    Ok(plan)
}

/// Mark a plan fetched for a selected workload row with that report's catalog.
/// The caller binds the fetch to the row and requested plan ID. The row supplies no statement or clock here.
pub fn mark_report_plan_in(
    view: PlanView<'_>,
    snapshot: ResolvedSnapshot<'_>,
    query: &QueryStat,
) -> crate::Result<Plan> {
    let view = PlanView::resolve(view.wire(), snapshot.roster())?;
    let wire = snapshot.wire();
    if view.id() != snapshot.engine().id() || !wire.queries().iter().any(|row| std::ptr::eq(row, query)) {
        return Err(crate::EngineRefusal::InvalidSource.into());
    }
    let input = PlanInput::for_policy(view.wire().portable(), view.policy());
    let mut plan = view.wire().clone();
    mark_plan_for(&mut plan, wire, snapshot.engine().plan_policy().catalog_numbers(), &view.id(), |object| {
        input.is_system_object(object)
    });
    Ok(plan)
}

fn carries_plan(snapshot: &Snapshot, plan: &Plan) -> bool {
    snapshot.queries().iter().any(|row| {
        row.plan
            .iter()
            .chain(row.plan_history.iter().filter_map(|history| history.captured_plan.as_ref()))
            .any(|captured| std::ptr::eq(captured, plan))
    })
}

fn mark_plan_for(
    plan: &mut Plan,
    snapshot: &Snapshot,
    numbers: PlanCatalogNumbers,
    owner: &EngineId,
    is_system_object: impl Fn(&str) -> bool + Copy,
) {
    if let Some(statement) = plan.statement.clone() {
        mark_query_for(plan, &statement, owner);
    }
    SnapshotCatalog::new(snapshot, &snapshot.columns, numbers).apply(plan, false, owner, is_system_object);
    if &snapshot.server.engine == owner {
        let indexes = indexes(&snapshot.indexes);
        apply_possible_keys_for(plan, &indexes, owner);
        plan.edit_portable(|plan| {
            apply_index_methods(&mut plan.root, &indexes);
            Ok(())
        })
        .expect("marking index methods preserves the paired plan");
    }
}

/// Mark the plans carried by the snapshot's workload, using each row's own statement and clock.
/// Absent plans keep their slot. A refused plan aborts projection before any catalog facts are applied.
pub fn mark_snapshot_in(snapshot: ResolvedSnapshot<'_>) -> crate::ResolveResult<Vec<Option<Plan>>> {
    let rows = admitted_workload_rows(snapshot)?;
    if rows.iter().all(Option::is_none) {
        return Ok(vec![None; rows.len()]);
    }
    let catalog = SnapshotCatalog::new(
        snapshot.wire(),
        &snapshot.wire().columns,
        snapshot.engine().plan_policy().catalog_numbers(),
    );
    let end = snapshot
        .wire()
        .workload
        .as_ref()
        .and_then(|workload| workload.window_end.as_deref().and_then(format::epoch_seconds));
    Ok(rows
        .into_iter()
        .map(|row| {
            let (query, view) = row?;
            let stopped = query_stopped(end, query.last_seen.as_deref());
            let input = PlanInput::for_policy(view.wire().portable(), view.policy());
            let mut plan = view.wire().clone();
            mark_query_for(&mut plan, &query.text, &view.id());
            catalog.apply_attached(&mut plan, stopped, input);
            Some(plan)
        })
        .collect())
}

/// Mark possible keys on the snapshot's workload plans using its index catalog.
/// Absent plans keep their slot. A refused plan aborts projection before any catalog facts are applied.
pub fn mark_snapshot_keys_in(snapshot: ResolvedSnapshot<'_>) -> crate::ResolveResult<Vec<Option<Plan>>> {
    let rows = admitted_workload_rows(snapshot)?;
    if rows.iter().all(Option::is_none) {
        return Ok(vec![None; rows.len()]);
    }
    let indexes = indexes(&snapshot.wire().indexes);
    Ok(rows
        .into_iter()
        .map(|row| {
            let (_, view) = row?;
            let mut plan = view.wire().clone();
            if view.id() == snapshot.engine().id() {
                apply_possible_keys_for(&mut plan, &indexes, &view.id());
            }
            Some(plan)
        })
        .collect())
}

fn admitted_workload_rows(
    snapshot: ResolvedSnapshot<'_>,
) -> crate::ResolveResult<Vec<Option<(&QueryStat, PlanView<'_>)>>> {
    snapshot
        .wire()
        .queries()
        .iter()
        .map(|query| {
            query
                .plan
                .as_ref()
                .map(|plan| PlanView::resolve(plan, snapshot.roster()).map(|view| (query, view)))
                .transpose()
        })
        .collect()
}

fn query_stopped(window_end: Option<f64>, last_seen: Option<&str>) -> bool {
    window_end.zip(last_seen.and_then(format::epoch_seconds)).is_some_and(|(end, last)| end - last >= 86_400.0)
}

pub fn mark_changed_columns(plan: &mut Plan, catalog: &[ColumnInfo]) {
    apply_changed_columns(plan, &columns(catalog));
}

pub fn mark_possible_keys(plan: &mut Plan, catalog: &[IndexStat]) {
    apply_possible_keys(plan, &indexes(catalog));
}

pub fn mark_snapshot_index_kinds(snapshot: &mut Snapshot) {
    let Some(workload) = snapshot.workload.as_mut() else { return };
    let indexes = indexes(&snapshot.indexes);
    for plan in
        workload.queries.iter_mut().filter_map(|q| q.plan.as_mut()).filter(|plan| plan.engine == snapshot.server.engine)
    {
        plan.edit_portable(|plan| {
            apply_index_methods(&mut plan.root, &indexes);
            Ok(())
        })
        .expect("marking index methods preserves the paired plan");
    }
}

pub fn mark_snapshot_keys(snapshot: &mut Snapshot) {
    let Some(workload) = snapshot.workload.as_mut() else { return };
    let indexes = indexes(&snapshot.indexes);
    for plan in
        workload.queries.iter_mut().filter_map(|q| q.plan.as_mut()).filter(|plan| plan.engine == snapshot.server.engine)
    {
        apply_possible_keys(plan, &indexes);
    }
}

fn columns(columns: &[ColumnInfo]) -> Vec<CatalogColumn<'_>> {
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

fn indexes(indexes: &[IndexStat]) -> Vec<CatalogIndex<'_>> {
    indexes
        .iter()
        .map(|index| CatalogIndex {
            schema: &index.schema,
            table: &index.table,
            name: &index.name,
            kind: &index.kind,
            enabled: !index.is_disabled,
            columns: index.key_names(),
        })
        .collect()
}

// Use only unambiguous logical optimizer estimates. A physical page count or a storage entry is not a SQL row.
fn logical_rows(tables: &[crate::TableStat]) -> HashMap<String, Option<f64>> {
    let mut rows = HashMap::new();
    for table in tables {
        rows.entry(table.qualified())
            .and_modify(|value| *value = None)
            .or_insert(table.rows.filter(|value| value.is_finite() && *value >= 0.0));
    }
    rows
}

fn partition_parents(tables: &[crate::TableStat]) -> HashMap<(String, String), Option<crate::plan::PlanRelationName>> {
    use crate::plan::{PlanRelationName, SqlIdent};
    let name = |table: &crate::TableStat| {
        Some(PlanRelationName {
            catalog: None,
            schema: Some(SqlIdent::new(table.schema.as_str()).ok()?),
            relation: SqlIdent::new(table.name.as_str()).ok()?,
        })
    };
    let mut parents = HashMap::new();
    for table in tables {
        let parent = table.partition_of.as_ref().and_then(|parent| {
            let mut candidates = tables.iter().filter(|candidate| candidate.qualified() == *parent);
            let candidate = candidates.next()?;
            candidates.next().is_none().then(|| name(candidate)).flatten()
        });
        parents
            .entry((table.schema.clone(), table.name.clone()))
            .and_modify(|previous| *previous = None)
            .or_insert(parent);
        for chunk in table
            .storage
            .as_ref()
            .and_then(|s| s.hypertable.as_ref())
            .and_then(|h| h.chunk_details.as_ref())
            .into_iter()
            .flatten()
        {
            parents
                .entry((chunk.schema.clone(), chunk.name.clone()))
                .and_modify(|previous| *previous = None)
                .or_insert_with(|| name(table));
        }
    }
    parents
}

fn table_kinds(tables: &[crate::TableStat]) -> HashMap<String, Option<String>> {
    let mut kinds = HashMap::new();
    for table in tables {
        kinds.entry(table.qualified()).and_modify(|kind| *kind = None).or_insert_with(|| table.kind.clone());
        for chunk in table
            .storage
            .as_ref()
            .and_then(|s| s.hypertable.as_ref())
            .and_then(|h| h.chunk_details.as_ref())
            .into_iter()
            .flatten()
        {
            kinds
                .entry(format!("{}.{}", chunk.schema, chunk.name))
                .and_modify(|kind| *kind = None)
                .or_insert_with(|| Some("timescale-chunk".into()));
        }
    }
    kinds
}

fn parallel_settings(snapshot: &Snapshot, names: ParallelCatalogSettings) -> Vec<(&'static str, String)> {
    let setting = |name: &str, scope: &str| {
        snapshot
            .settings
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

fn scanned_table_indexes(snapshot: &Snapshot) -> Vec<CatalogTable> {
    if snapshot.indexes.is_empty() {
        return Vec::new();
    }
    snapshot
        .tables
        .iter()
        .map(|t| CatalogTable {
            schema: t.schema.clone(),
            name: t.name.clone(),
            indexes: snapshot
                .indexes
                .iter()
                .filter(|i| {
                    i.schema.eq_ignore_ascii_case(&t.schema) && i.table.eq_ignore_ascii_case(&t.name) && !i.is_disabled
                })
                .map(|i| crate::PlanIndexColumns {
                    name: i.name.clone(),
                    hash_columns: i.docdb.as_ref().map(|d| d.hash_columns.clone()),
                    columns: i.key_names().into_iter().map(str::to_string).collect(),
                })
                .collect(),
        })
        .collect()
}

/// Statistics belong to the exact plan selected from this acquisition.
pub fn compare_catalog_in<'a>(
    plan: PlanView<'a>,
    snapshot: ResolvedSnapshot<'a>,
) -> crate::Result<culprit_plans::CompareCatalog<'a>> {
    let recorded = snapshot.wire();
    if plan.id() != snapshot.engine().id() || !carries_plan(recorded, plan.wire()) {
        return Err(crate::EngineRefusal::InvalidSource.into());
    }
    let bytes = serde_json::to_vec(recorded).map_err(|_| crate::EngineRefusal::InvalidSource)?;
    let revision = crate::telemetry::digest(&bytes);
    let identity = recorded
        .identity
        .as_ref()
        .filter(|identity| identity.comparison(identity).allows_comparison())
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| crate::EngineRefusal::InvalidSource)?;
    let statistics = recorded
        .statistics
        .iter()
        .map(|row| culprit_plans::plan_compare::CatalogStatistic {
            schema: row.schema.clone(),
            table: row.table.clone(),
            name: row.name.clone(),
            last_updated: row.last_updated.clone(),
            rows: row.rows,
            rows_sampled: row.rows_sampled,
            modifications: row.modifications,
            auto_created: row.auto_created,
        })
        .collect();
    Ok(culprit_plans::CompareCatalog::from_verified_catalog(
        plan.wire().portable(),
        &recorded.id,
        &recorded.taken_at,
        revision,
        &recorded.server.database,
        identity,
        statistics,
    ))
}

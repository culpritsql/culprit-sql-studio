//! Project the workload and catalog facts read by the native snapshot into plan inputs.

use crate::{IndexStat, QueryStat, ResolvedSnapshot, SnapshotDraft as Snapshot, engines::PlanView};
use culprit_check_kit::engine_policy::AnalysisPolicies;
use culprit_checks::plan_catalog::{
    catalog_columns, parallel_settings as extract_parallel_settings, stopped_for_catalog,
};
use culprit_model::{ParallelCatalogSettings, PlanCatalogNumbers, catalog::ColumnInfo};
use culprit_portable_roster::BuiltinPlan as Plan;

use culprit_plans::insights::PlanInput;

use super::{
    CatalogContext, EngineId, HashMap, apply_catalog_for, apply_changed_columns, apply_possible_keys,
    apply_possible_keys_for, mark_query_for, mark_table_indexes_for,
};
use culprit_checks::plan_catalog::{CatalogColumn, CatalogIndex, CatalogTable, apply_index_methods};

struct SnapshotCatalog<'a> {
    owner: EngineId,
    database: &'a str,
    columns: Vec<CatalogColumn<'a>>,
    tables: Vec<CatalogTable>,
    partitions: HashMap<(String, String), Option<culprit_model::PlanRelationName>>,
    kinds: HashMap<String, Option<String>>,
    rows: Option<HashMap<String, Option<f64>>>,
    parallel: Option<Vec<(&'static str, String)>>,
    policies: &'a AnalysisPolicies,
}

impl<'a> SnapshotCatalog<'a> {
    fn new(
        snapshot: &'a Snapshot,
        owner: culprit_model::ResolvedEngine,
        catalog_columns: &'a [ColumnInfo],
        numbers: PlanCatalogNumbers,
        policies: &'a AnalysisPolicies,
    ) -> Self {
        Self {
            owner: owner.id(),
            database: &snapshot.server.database,
            columns: columns(catalog_columns),
            tables: scanned_table_indexes(snapshot),
            partitions: partition_parents(&snapshot.tables),
            kinds: table_kinds(&snapshot.tables, policies.plan_for_engine(owner).hypertable_chunk_table_kind),
            rows: numbers.logical_table_row_estimates.then(|| logical_rows(&snapshot.tables)),
            parallel: numbers.parallel_settings.map(|settings| parallel_settings(snapshot, settings)),
            policies,
        }
    }

    fn apply(&self, plan: &mut Plan, stopped: bool, policy: culprit_model::PlanPolicy) {
        if &self.owner != policy.id {
            return;
        }
        let spec = crate::engines::native_spec_for_id(policy.id);
        apply_catalog_for(
            plan,
            CatalogContext {
                database: self.database,
                columns: &self.columns,
                tables: &self.tables,
                partition_parents: &self.partitions,
                table_kinds: &self.kinds,
                preserved_table_kinds: spec.preserved_plan_table_kinds(),
                logical_rows: self.rows.as_ref(),
                parallel_settings: self.parallel.as_deref().map(|settings| (&self.owner, settings)),
                stopped,
                check_changed_columns: self.policies.plan_for_policy(policy).checks_changed_columns,
            },
            policy,
        );
    }

    fn apply_attached(&self, plan: &mut Plan, stopped: bool, input: PlanInput<'_>) {
        if self.owner == input.id() {
            self.apply(plan, stopped, input.policy());
        } else {
            // The row identifies the table catalog, but the standalone result owns only its plan's engine.
            // Retain the index column list without importing the catalog engine's native key semantics.
            plan.edit_portable(|plan| {
                mark_table_indexes_for(&mut plan.root, &self.tables, false, false, Some(self.database), input.policy());
                Ok(())
            })
            .expect("marking catalog indexes preserves the paired plan");
        }
    }
}

/// Mark the plan's own statement, and use the admitted catalog when this exact plan is carried by the snapshot.
/// A detached plan has no captured database identity. Equal table names or engine IDs cannot supply that link.
pub fn mark_plan_in(view: PlanView<'_>, snapshot: ResolvedSnapshot<'_>) -> culprit_model::error::Result<Plan> {
    let view = PlanView::resolve(view.wire(), snapshot.roster())?;
    let input = PlanInput::for_policy(view.wire().portable(), view.policy());
    let policies = snapshot.policies();
    let mut plan = view.wire().clone();
    if let Some(statement) = plan.statement.clone() {
        mark_query_for(&mut plan, &statement, view.policy(), policies);
    }
    if carries_plan(snapshot.wire(), view.wire()) {
        let wire = snapshot.wire();
        let catalog = SnapshotCatalog::new(
            wire,
            snapshot.engine(),
            &wire.columns,
            snapshot.engine().plan_policy().catalog_numbers(),
            policies,
        );
        catalog.apply_attached(&mut plan, false, input);
        if view.id() == snapshot.engine().id() {
            let indexes = indexes(&wire.indexes);
            apply_possible_keys_for(&mut plan, &indexes, view.policy(), policies);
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
) -> culprit_model::error::Result<Plan> {
    let view = PlanView::resolve(view.wire(), snapshot.roster())?;
    let wire = snapshot.wire();
    if view.id() != snapshot.engine().id() || !wire.queries().iter().any(|row| std::ptr::eq(row, query)) {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    let mut plan = view.wire().clone();
    mark_plan_for(&mut plan, wire, snapshot.engine(), view.policy(), snapshot.policies());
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
    snapshot_owner: culprit_model::ResolvedEngine,
    policy: culprit_model::PlanPolicy,
    policies: &AnalysisPolicies,
) {
    let owner = policy.id;
    if let Some(statement) = plan.statement.clone() {
        mark_query_for(plan, &statement, policy, policies);
    }
    SnapshotCatalog::new(snapshot, snapshot_owner, &snapshot.columns, policy.catalog_numbers(), policies)
        .apply(plan, false, policy);
    if &snapshot.server.engine == owner {
        let indexes = indexes(&snapshot.indexes);
        apply_possible_keys_for(plan, &indexes, policy, policies);
        plan.edit_portable(|plan| {
            apply_index_methods(&mut plan.root, &indexes);
            Ok(())
        })
        .expect("marking index methods preserves the paired plan");
    }
}

/// Mark the plans carried by the snapshot's workload, using each row's own statement and clock.
/// Absent plans keep their slot. A refused plan aborts projection before any catalog facts are applied.
pub fn mark_snapshot_in(snapshot: ResolvedSnapshot<'_>) -> culprit_model::ResolveResult<Vec<Option<Plan>>> {
    let rows = admitted_workload_rows(snapshot)?;
    if rows.iter().all(Option::is_none) {
        return Ok(vec![None; rows.len()]);
    }
    let policies = snapshot.policies();
    let catalog = SnapshotCatalog::new(
        snapshot.wire(),
        snapshot.engine(),
        &snapshot.wire().columns,
        snapshot.engine().plan_policy().catalog_numbers(),
        policies,
    );
    let workload = snapshot.wire().workload.as_ref();
    let complete =
        workload.is_some_and(|w| culprit_check_kit::evidence::complete_workload(w, &snapshot.wire().sources));
    Ok(rows
        .into_iter()
        .map(|row| {
            let (query, view) = row?;
            let stopped = workload.is_some_and(|w| stopped_for_catalog(w, query, complete));
            let input = PlanInput::for_policy(view.wire().portable(), view.policy());
            let mut plan = view.wire().clone();
            mark_query_for(&mut plan, &query.text, view.policy(), policies);
            catalog.apply_attached(&mut plan, stopped, input);
            Some(plan)
        })
        .collect())
}

/// Mark possible keys on the snapshot's workload plans using its index catalog.
/// Absent plans keep their slot. A refused plan aborts projection before any catalog facts are applied.
pub fn mark_snapshot_keys_in(snapshot: ResolvedSnapshot<'_>) -> culprit_model::ResolveResult<Vec<Option<Plan>>> {
    let rows = admitted_workload_rows(snapshot)?;
    if rows.iter().all(Option::is_none) {
        return Ok(vec![None; rows.len()]);
    }
    let indexes = indexes(&snapshot.wire().indexes);
    let policies = snapshot.policies();
    Ok(rows
        .into_iter()
        .map(|row| {
            let (_, view) = row?;
            let mut plan = view.wire().clone();
            if view.id() == snapshot.engine().id() {
                apply_possible_keys_for(&mut plan, &indexes, view.policy(), policies);
            }
            Some(plan)
        })
        .collect())
}

fn admitted_workload_rows(
    snapshot: ResolvedSnapshot<'_>,
) -> culprit_model::ResolveResult<Vec<Option<(&QueryStat, PlanView<'_>)>>> {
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
    catalog_columns(columns)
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

fn partition_parents(
    tables: &[crate::TableStat],
) -> HashMap<(String, String), Option<culprit_model::PlanRelationName>> {
    use culprit_model::{PlanRelationName, SqlIdent};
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

fn table_kinds(tables: &[crate::TableStat], chunk_kind: Option<&str>) -> HashMap<String, Option<String>> {
    let mut kinds = HashMap::new();
    for table in tables {
        kinds.entry(table.qualified()).and_modify(|kind| *kind = None).or_insert_with(|| table.kind.clone());
        let Some(chunk_kind) = chunk_kind else { continue };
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
                .or_insert_with(|| Some(chunk_kind.into()));
        }
    }
    kinds
}

fn parallel_settings(snapshot: &Snapshot, names: ParallelCatalogSettings) -> Vec<(&'static str, String)> {
    extract_parallel_settings(&snapshot.settings, names)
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
                .map(|i| culprit_model::plan::facts::PlanIndexColumns {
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
) -> culprit_model::error::Result<culprit_plans::CompareCatalog<'a>> {
    let recorded = snapshot.wire();
    if plan.id() != snapshot.engine().id() || !carries_plan(recorded, plan.wire()) {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    let bytes = serde_json::to_vec(recorded).map_err(|_| culprit_model::EngineRefusal::InvalidSource)?;
    let revision = culprit_model::plan::digest(&bytes);
    let identity = recorded
        .identity
        .as_ref()
        .filter(|identity| identity.comparison(identity).allows_comparison())
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| culprit_model::EngineRefusal::InvalidSource)?;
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

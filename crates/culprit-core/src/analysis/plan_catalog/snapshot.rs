//! Project the workload and catalog facts read by the native snapshot into plan inputs.

use super::{apply_changed_columns, apply_possible_keys, apply_possible_keys_for, mark_query_for};
use crate::analysis::indexes::diagnosis::search_index;
use crate::{IndexStat, QueryStat, ResolvedSnapshot, SnapshotDraft as Snapshot, engines::PlanView};
use culprit_checks::plan_catalog::{
    CatalogIndex, apply_index_methods, catalog_columns, observations::CatalogContext, stopped_for_catalog,
};
use culprit_model::catalog::ColumnInfo;
use culprit_portable_roster::BuiltinPlan as Plan;

fn catalog(snapshot: ResolvedSnapshot<'_>) -> CatalogContext<'_> {
    let wire = snapshot.wire();
    let tables = wire.tables.iter().map(|table| {
        let chunks = table
            .storage
            .as_ref()
            .and_then(|storage| storage.hypertable.as_ref())
            .and_then(|parent| parent.chunk_details.as_ref())
            .into_iter()
            .flatten()
            .map(|chunk| (chunk.schema.as_str(), chunk.name.as_str()));
        (&table.base, chunks)
    });
    CatalogContext::new(
        snapshot.engine(),
        snapshot.policies(),
        &wire.server.database,
        &wire.columns,
        &wire.settings,
        tables,
        wire.indexes.iter().map(search_index),
    )
}

/// Mark the plan's own statement, and use the admitted catalog when this exact plan is carried by the snapshot.
/// A detached plan has no captured database identity. Equal table names or engine IDs cannot supply that link.
pub fn mark_plan_in(view: PlanView<'_>, snapshot: ResolvedSnapshot<'_>) -> culprit_model::error::Result<Plan> {
    let view = PlanView::resolve(view.wire(), snapshot.roster())?;
    let attached = carries_plan(snapshot.wire(), view.wire());
    Ok(mark_plan(view, snapshot, attached))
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
    Ok(mark_plan(view, snapshot, true))
}

fn carries_plan(snapshot: &Snapshot, plan: &Plan) -> bool {
    snapshot.queries().iter().any(|row| {
        row.plan
            .iter()
            .chain(row.plan_history.iter().filter_map(|history| history.captured_plan.as_ref()))
            .any(|captured| std::ptr::eq(captured, plan))
    })
}

fn mark_plan(view: PlanView<'_>, snapshot: ResolvedSnapshot<'_>, attached: bool) -> Plan {
    let mut plan = view.wire().clone();
    if let Some(statement) = view.wire().statement.as_deref() {
        mark_query_for(&mut plan, statement, view.policy(), snapshot.policies());
    }
    if !attached {
        return plan;
    }
    catalog(snapshot).apply_attached(&mut plan, false, view.policy());
    if view.id() == snapshot.engine().id() {
        let indexes = indexes(&snapshot.wire().indexes);
        apply_possible_keys_for(&mut plan, &indexes, view.policy(), snapshot.policies());
        plan.edit_portable(|plan| {
            apply_index_methods(&mut plan.root, &indexes);
            Ok(())
        })
        .expect("marking index methods preserves the paired plan");
    }
    plan
}

/// Mark the plans carried by the snapshot's workload, using each row's own statement and clock.
/// Absent plans keep their slot. A refused plan aborts projection before any catalog facts are applied.
pub fn mark_snapshot_in(snapshot: ResolvedSnapshot<'_>) -> culprit_model::ResolveResult<Vec<Option<Plan>>> {
    let rows = admitted_workload_rows(snapshot)?;
    if rows.iter().all(Option::is_none) {
        return Ok(vec![None; rows.len()]);
    }
    let policies = snapshot.policies();
    let catalog = catalog(snapshot);
    let workload = snapshot.wire().workload.as_ref();
    let complete =
        workload.is_some_and(|w| culprit_check_kit::evidence::complete_workload(w, &snapshot.wire().sources));
    Ok(rows
        .into_iter()
        .map(|row| {
            let (query, view) = row?;
            let stopped = workload.is_some_and(|w| stopped_for_catalog(w, query, complete));
            let mut plan = view.wire().clone();
            mark_query_for(&mut plan, &query.text, view.policy(), policies);
            catalog.apply_attached(&mut plan, stopped, view.policy());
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
    apply_changed_columns(plan, &catalog_columns(catalog));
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

fn indexes(indexes: &[IndexStat]) -> Vec<CatalogIndex<'_>> {
    indexes.iter().map(|index| CatalogIndex::from(&index.base)).collect()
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

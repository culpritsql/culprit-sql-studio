//! Project the workload and catalog facts read by the native snapshot into plan inputs.

use crate::analysis::indexes::diagnosis::search_index;
use crate::{QueryStat, ResolvedSnapshot, SnapshotDraft as Snapshot, engines::PlanView};
use culprit_checks::plan_catalog::{mark_statistics_maintenance, observations::CatalogContext, stopped_for_catalog};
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
    let statement = view.wire().statement.as_deref();
    if carries_plan(snapshot.wire(), view.wire()) {
        return catalog(snapshot).project_attached(view, statement, false);
    }
    let Some(statement) = statement else { return Ok(view.wire().clone()) };
    view.wire().project_portable(|plan| {
        mark_statistics_maintenance(plan, statement, view.policy(), snapshot.policies());
        Ok(())
    })
}

/// Mark a plan fetched for a selected workload row with that report's catalog.
/// The caller binds the fetch to the requested plan ID. Its row supplies the recorded SQL,
/// while its workload clock can only be used separately for an exact matching plan.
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
    catalog(snapshot).project_attached(view, Some(&query.text), false)
}

fn carries_plan(snapshot: &Snapshot, plan: &Plan) -> bool {
    snapshot.queries().iter().any(|row| {
        row.plan
            .iter()
            .chain(row.plan_history.iter().filter_map(|history| history.captured_plan.as_ref()))
            .any(|captured| std::ptr::eq(captured, plan))
    })
}

/// Mark the plans carried by the snapshot's workload, using each row's own statement and clock.
/// Absent plans keep their slot. A refused plan aborts projection before any catalog facts are applied.
pub fn mark_snapshot_in(snapshot: ResolvedSnapshot<'_>) -> culprit_model::ResolveResult<Vec<Option<Plan>>> {
    let Some(workload) = snapshot.wire().workload.as_ref() else { return Ok(Vec::new()) };
    let rows = admitted_workload_rows(snapshot)?;
    if rows.iter().all(Option::is_none) {
        return Ok(vec![None; rows.len()]);
    }
    let catalog = catalog(snapshot);
    let complete = culprit_check_kit::evidence::complete_workload(workload, &snapshot.wire().sources);
    rows.into_iter()
        .map(|row| {
            let Some((query, view)) = row else { return Ok(None) };
            catalog
                .project_attached(view, Some(&query.text), stopped_for_catalog(workload, query, complete))
                .map(Some)
                .map_err(|_| culprit_model::EngineRefusal::InvalidSource)
        })
        .collect()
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

/// Statistics belong to the exact plan selected from this acquisition.
pub fn compare_catalog_in<'a>(
    plan: PlanView<'a>,
    snapshot: ResolvedSnapshot<'a>,
) -> culprit_model::error::Result<culprit_plans::CompareCatalog<'a>> {
    let recorded = snapshot.wire();
    if plan.id() != snapshot.engine().id() || !carries_plan(recorded, plan.wire()) {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    let revision =
        culprit_model::Digest::json(recorded).map_err(|_| culprit_model::EngineRefusal::InvalidSource)?.into_string();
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

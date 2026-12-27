//! What the streamed reads send, in every layout that a server can report.
use crate::catalog::{
    capture::CatalogRead,
    reads::{capture::object_list::objects_sql, index_operations, indexes, partitions, statistics, tables, triggers},
    sql::{self, CatalogWindow, IndexState, ObjectSelection},
};
use crate::plan_cache::reads::{
    actual,
    cached_definitions::{Limits, listed},
    cached_runtime, grants, relational_inputs, retained_definitions, statement_plans,
};
use crate::query_store::reads::{compilation, costs};
use crate::resources::{hyperscale_log_components as hyperscale, instance::pressure, reads::sql as resources};
use culprit_model::Result;
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_protocol::CollectionBudget;

pub(crate) fn catalog(read: CatalogRead, budget: &CollectionBudget) -> Vec<String> {
    let limit = MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize);
    let about = |window| match read {
        CatalogRead::Tables => vec![tables::window_sql(&tables::Layout::new(true), window)],
        CatalogRead::Indexes => [IndexState::Use, IndexState::Size]
            .map(|state| indexes::window_sql(&indexes::Layout { state, expression_limit: limit }, window))
            .to_vec(),
        CatalogRead::IndexOperations => {
            let mut statements = vec![index_operations::Layout::inventory_sql()];
            for layout in index_operations::Layout::declared_layouts() {
                statements.push(index_operations::select_sql(&layout));
            }
            statements
        }
        CatalogRead::Columns => vec![sql::column_window(limit, window)],
        CatalogRead::CheckConstraints => vec![sql::check_constraints(limit, window)],
        CatalogRead::ForeignKeys => vec![sql::foreign_key_window(window)],
        CatalogRead::Statistics => vec![statistics::window_sql(window)],
        CatalogRead::Objects => vec![sql::objects(ObjectSelection::All(window))],
        CatalogRead::Triggers => vec![triggers::select_sql(triggers::Selection::AllDml(window))],
        CatalogRead::Partitions => vec![partitions::select_sql(partitions::Selection::AllIndexes(window), limit)],
    };
    let mut statements: Vec<String> = match objects_sql(read) {
        Some(objects) => std::iter::once(objects).chain(CatalogWindow::PARTS.into_iter().flat_map(about)).collect(),
        None => about(CatalogWindow::All),
    };
    if read == CatalogRead::Indexes {
        statements.push(sql::INDEX_USE.to_owned());
    }
    statements
}

/// The load is checked again before the stream starts.
fn admitted(mut statements: Vec<String>) -> Vec<String> {
    statements.extend([resources::DATABASE.latest(), pressure::instance_pressure_sql()]);
    statements
}

pub(crate) fn statement_grants() -> Vec<String> {
    let mut statements = grants::templates();
    statements.push(resources::DATABASE.latest());
    statements
}

pub(crate) fn cached_runtime() -> Vec<String> {
    admitted(cached_runtime::templates())
}

pub(crate) fn cached_definitions(budget: &CollectionBudget) -> Result<Vec<String>> {
    let limits = Limits::from_budget(budget)?;
    Ok(admitted(vec![listed::ranking_sql(), listed::list_sql(&limits)]))
}

pub(crate) fn statement_definitions(budget: &CollectionBudget) -> Result<Vec<String>> {
    Ok(admitted(vec![statement_plans::sql(&Limits::from_budget(budget)?)]))
}

pub(crate) fn retained_plans(budget: &CollectionBudget) -> Result<Vec<String>> {
    let mut statements = vec![
        crate::plan_capture::layout::Detail::PlanFacilities.query(),
        actual::SETTING_SQL.to_owned(),
        relational_inputs::sql::VERIFY.to_owned(),
    ];
    statements.extend(retained_definitions::templates(budget)?);
    Ok(admitted(statements))
}

pub(crate) fn query_compilation() -> Vec<String> {
    vec![
        costs::compilation_sql(),
        costs::compilation_snapshot_sql(),
        costs::heaviest_compilations_sql(),
        compilation::RECORDING_SQL.to_owned(),
    ]
}

pub(crate) fn log_components() -> Vec<String> {
    vec![hyperscale::LAYOUT.to_owned(), hyperscale::components_sql(true), hyperscale::components_sql(false)]
}

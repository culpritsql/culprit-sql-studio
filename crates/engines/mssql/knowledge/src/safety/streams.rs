//! What the streamed reads send, in every layout that a server can report.
use crate::catalog::{self, capture::CatalogRead, reads};
use crate::plan_cache::reads::{
    actual,
    cached_definitions::{Limits, listed},
    cached_runtime, grants, relational_inputs, retained_definitions, statement_plans,
};
use crate::query_store::reads::{compilation, costs};
use crate::resources::{hyperscale_log_components as hyperscale, instance::pressure, reads::sql as resources};
use culprit_model::Result;
use culprit_protocol::CollectionBudget;

pub(crate) fn catalog(read: CatalogRead, budget: &CollectionBudget) -> Vec<String> {
    match read {
        CatalogRead::Tables => reads::capture::statements::<reads::tables::Tables>(budget),
        CatalogRead::Indexes => reads::capture::statements::<reads::indexes::Indexes>(budget),
        CatalogRead::Columns => reads::capture::statements::<reads::columns::Columns>(budget),
        CatalogRead::CheckConstraints => {
            reads::capture::statements::<catalog::check_constraints::reads::CheckConstraints>(budget)
        }
        CatalogRead::ForeignKeys => reads::capture::statements::<reads::foreign_keys::ForeignKeys>(budget),
        CatalogRead::Statistics => reads::capture::statements::<reads::statistics::Statistics>(budget),
        CatalogRead::Objects => reads::capture::statements::<catalog::objects::reads::Objects>(budget),
        CatalogRead::Triggers => reads::capture::statements::<reads::triggers::Triggers>(budget),
        CatalogRead::Partitions => reads::capture::statements::<reads::partitions::Partitions>(budget),
    }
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

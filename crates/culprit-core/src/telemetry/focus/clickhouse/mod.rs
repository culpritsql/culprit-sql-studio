//! ClickHouse recorded-execution focus scope checks.
use super::*;

pub(super) fn recorded_execution_selector_for_scope(scope: &DiagnosticScope) -> Option<RecipeSelector> {
    let db = scope.target.database()?;
    match scope.population {
        DiagnosticPopulation::Source { source: DiagnosticSourceKind::ClickHouseOperational, .. }
            if db.engine == crate::engine_ids::CLICKHOUSE
                && db.incarnation.as_deref().is_some_and(valid_key)
                && scope.source == CLICKHOUSE_OPERATIONAL_SOURCE =>
        {
            Some(RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution))
        }
        _ => None,
    }
}

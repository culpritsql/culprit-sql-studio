//! What SQL Server's catalog adds to a captured plan: columns whose type changed since, and the settings that decide
//! whether a plan may run in parallel now.

use culprit_check_kit::plan_catalog::{PlanCatalog, in_database};
use culprit_model::{
    PlanPolicy,
    catalog::Setting,
    plan::{
        PlanChangedColumn, PortablePlan, SqlIdent,
        facts::{count, nonnegative},
    },
};
use culprit_plans::insights::{
    CHANGED_SINCE_CAPTURE, COST_THRESHOLD, DATABASE_MAXDOP, SERVER_MAXDOP, conditions,
    predicates::{column_reference_in, convert_calls, is_column_operand_in},
};

pub fn complete(plan: &mut PortablePlan, policy: PlanPolicy, catalog: &PlanCatalog<'_>) {
    mark_changed_columns(plan, policy, catalog);
    mark_parallel_settings(plan, catalog.settings);
}

/// Recompute catalog-backed conversion context. A qualified operand never inherits another schema's column type.
fn mark_changed_columns(plan: &mut PortablePlan, policy: PlanPolicy, catalog: &PlanCatalog<'_>) {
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
            let Some(relation) = reference.catalog_relation().filter(|name| in_database(name, catalog.database)) else {
                continue;
            };
            let mut candidates = catalog.columns.iter().filter(|c| {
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

/// Read the settings again even when a plan carries earlier ones: only today's values say what a run would do now.
fn mark_parallel_settings(plan: &mut PortablePlan, settings: &[Setting]) {
    for key in [COST_THRESHOLD, SERVER_MAXDOP, DATABASE_MAXDOP] {
        plan.props.remove(key);
    }
    let mut read = |key: &str, name: &str, scope: &str| {
        let value = settings
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name) && s.scope.eq_ignore_ascii_case(scope))
            .map(|s| s.value.trim())?;
        let number = value.parse::<f64>().ok()?;
        plan.props.insert(key.into(), value.into());
        nonnegative(number)
    };
    let cost_threshold = read(COST_THRESHOLD, "cost threshold for parallelism", "server");
    let server = read(SERVER_MAXDOP, "max degree of parallelism", "server").and_then(count);
    let database = read(DATABASE_MAXDOP, "MAXDOP", "database").and_then(count);
    plan.facts.cost_threshold_for_parallelism = cost_threshold;
    plan.facts.server_maxdop = server;
    plan.facts.database_maxdop = database;
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::{
        plan_catalog::{CatalogColumn, CatalogIndexes},
        test_support::{plan_of, step},
    };
    use culprit_model::plan::{NodeKind, PlanConversion, PlanConversionIssue};

    #[test]
    fn a_column_changed_its_type_only_where_its_own_schema_says_so() {
        let fixture = crate::tests::healthy().admit();
        let indexes = CatalogIndexes::new("db", []);
        let changed = |schema, data_type| {
            let mut plan = plan_of(crate::ID, step(NodeKind::Scan, 1.0), "archive", "jobs");
            plan.facts.conversions = vec![PlanConversion {
                issue: PlanConversionIssue::SeekPlan,
                expression: "CONVERT_IMPLICIT(nvarchar(64),[db].[archive].[jobs].[name],0)=[@p1]".into(),
            }];
            let columns = [CatalogColumn { schema, table: "jobs", name: "name", data_type }];
            let catalog = PlanCatalog { database: "db", columns: &columns, settings: &[], indexes: &indexes };
            complete(&mut plan, fixture.engine().plan_policy(), &catalog);
            plan.facts().changed_columns.len()
        };
        assert_eq!(changed("archive", "nvarchar(64)"), 1);
        assert_eq!(changed("archive", "varchar(64)"), 0, "it still has the type that the plan converts");
        assert_eq!(changed("current", "nvarchar(64)"), 0, "a table of the same name elsewhere");
    }
}

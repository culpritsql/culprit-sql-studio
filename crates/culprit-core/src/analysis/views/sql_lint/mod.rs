//! Offline migration and DDL SQL linter adapter over Core's snapshot and admitted engine contribution.

#[cfg(test)]
mod tests;

use std::sync::LazyLock;

use crate::analysis::plan_presentation::PlanInput;
use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_check_kit::sql_lint::{
    LintIndex, LintTable, MAX_LINT_SQL_BYTES, SqlLintCatalog, SqlLintLimitation, SqlLintRefusal, SqlLintWorkload,
    try_contains_identifier,
};
use culprit_checks::sql_lint::{try_apply_sql_fixes_with, try_lint_sql_with};
use culprit_model::{
    CheckId,
    engine_access::{CheckPlans, EngineAccess},
    error::Error,
};
#[cfg(test)]
mod alter_table {
    pub(super) use culprit_checks::sql_lint::normalized_base_type;
}
#[cfg(test)]
mod lex {
    pub(super) use culprit_check_kit::sql_lint::{compact_sql, split_statement_spans, split_statements};
}
#[cfg(test)]
mod rewrite {
    pub(super) use culprit_check_kit::sql_lint::confirmed_statement_spans;
}
use culprit_model::Profile;
use culprit_model::finding::QueryRef;

static CHECK_ID: LazyLock<CheckId> = LazyLock::new(|| CheckId::parse("sql-lint").expect("declared check ID"));

struct SnapshotWorkload<'a> {
    snapshot: &'a Snapshot,
    profile: &'a Profile,
    plans: Option<CheckPlans<'a>>,
}

impl SqlLintWorkload for SnapshotWorkload<'_> {
    fn active_queries_touching(&self, schema: &str, table: &str, column: Option<&str>) -> Vec<QueryRef> {
        self.active_queries_touching_with_limitations(schema, table, column, &mut Vec::new())
    }

    fn active_queries_touching_with_limitations(
        &self,
        schema: &str,
        table: &str,
        column: Option<&str>,
        limitations: &mut Vec<SqlLintLimitation>,
    ) -> Vec<QueryRef> {
        let grammar = self.profile.grammar();
        let qualified = format!("{schema}.{table}").to_ascii_lowercase();
        let table_lower = table.to_ascii_lowercase();
        let mut active = Vec::new();
        for q in self.snapshot.queries() {
            let plan = crate::analysis::support::check_query_plan(q, self.plans);
            if crate::analysis::support::check_monitoring_query(q, plan)
                || crate::analysis::query_is_history(self.snapshot, q)
            {
                continue;
            }
            if plan.is_none() && q.text.len() > MAX_LINT_SQL_BYTES {
                limitations.push(SqlLintLimitation::WorkloadQueryTooLarge {
                    bytes: q.text.len(),
                    max_bytes: MAX_LINT_SQL_BYTES,
                });
                continue;
            }
            if !culprit_check_kit::statement_handle::touches_table(
                q,
                plan.map(PlanInput::wire),
                &qualified,
                &table_lower,
                grammar,
            ) {
                continue;
            }
            match column {
                None => active.push(q),
                Some(col) => match try_contains_identifier(&q.text, col, grammar) {
                    Ok(true) => active.push(q),
                    Ok(false) => {}
                    Err(SqlLintRefusal::InputTooLarge { bytes, max_bytes }) => {
                        limitations.push(SqlLintLimitation::WorkloadQueryTooLarge { bytes, max_bytes });
                    }
                    Err(SqlLintRefusal::TooManyStatements { max_statements }) => {
                        limitations.push(SqlLintLimitation::TooManyStatements { max_statements });
                    }
                },
            }
        }
        culprit_check_kit::workload_finding::query_refs(&active)
    }
}

fn with_catalog<R>(snapshot: &Snapshot, f: impl FnOnce(&SqlLintCatalog<'_>) -> R) -> R {
    let tables: Vec<LintTable<'_>> = snapshot
        .tables
        .iter()
        .map(|t| LintTable {
            schema: &t.schema,
            name: &t.name,
            rows: t.rows,
            planner_rows: t.storage.as_ref().and_then(|s| s.planner_rows),
            total_bytes: t.total_bytes,
            data_bytes: t.data_bytes,
            kind: t.kind.as_deref(),
        })
        .collect();
    let indexes: Vec<LintIndex<'_>> = snapshot
        .indexes
        .iter()
        .map(|i| LintIndex {
            schema: &i.schema,
            table: &i.table,
            name: &i.name,
            columns: &i.columns,
            is_disabled: i.is_disabled,
        })
        .collect();
    let catalog =
        SqlLintCatalog { server: &snapshot.server, tables: &tables, indexes: &indexes, columns: &snapshot.columns };
    f(&catalog)
}

/// Concrete Core SQL lint result retaining any typed bound or subject-validation limitations.
#[derive(Clone, Debug, Default)]
pub struct CoreSqlLintOutcome {
    pub findings: Vec<Finding>,
    pub limitations: Vec<SqlLintLimitation>,
}

pub fn lint_sql_outcome_in(
    snapshot: &Snapshot,
    sql: &str,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
) -> culprit_model::error::Result<CoreSqlLintOutcome> {
    engine.require_owner(snapshot.server.engine.clone())?;
    let profile = engine.profile();
    let contribution = crate::engines::native_spec(engine.resolved()).sql_lint_contribution();
    let workload = SnapshotWorkload { snapshot, profile, plans: Some(plans) };
    let outcome =
        with_catalog(snapshot, |catalog| try_lint_sql_with(&CHECK_ID, catalog, sql, profile, contribution, &workload))
            .map_err(|refusal| Error::invalid(refusal.to_string()))?;
    Ok(CoreSqlLintOutcome {
        findings: outcome.findings.into_iter().map(Finding::from).collect(),
        limitations: outcome.limitations,
    })
}

pub fn lint_sql_in(
    snapshot: &Snapshot,
    sql: &str,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
) -> culprit_model::error::Result<Vec<Finding>> {
    let outcome = lint_sql_outcome_in(snapshot, sql, engine, plans)?;
    if let Some(limitation) = outcome.limitations.first() {
        return Err(Error::invalid(limitation.to_string()));
    }
    Ok(outcome.findings)
}

pub fn apply_sql_fixes_in(
    snapshot: &Snapshot,
    sql: &str,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
) -> culprit_model::error::Result<(String, usize)> {
    engine.require_owner(snapshot.server.engine.clone())?;
    let profile = engine.profile();
    let contribution = crate::engines::native_spec(engine.resolved()).sql_lint_contribution();
    let workload = SnapshotWorkload { snapshot, profile, plans: Some(plans) };
    with_catalog(snapshot, |catalog| {
        try_apply_sql_fixes_with(&CHECK_ID, catalog, sql, profile, contribution, &workload)
    })
    .map_err(|refusal| Error::invalid(refusal.to_string()))
}

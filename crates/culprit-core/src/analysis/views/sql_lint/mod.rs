//! Offline migration and DDL SQL linter adapter over Core's snapshot and admitted engine contribution.

#[cfg(test)]
mod tests;

use std::sync::LazyLock;

use crate::{CheckId, CheckPlans, EngineAccess, Error, Finding, SnapshotDraft as Snapshot};
use culprit_checks::sql_lint::{
    LintIndex, LintTable, SqlLintCatalog, SqlLintWorkload, contains_identifier, try_apply_sql_fixes_with,
    try_lint_sql_with,
};
#[cfg(test)]
mod alter_table {
    pub(super) use culprit_checks::sql_lint::normalized_base_type;
}
#[cfg(test)]
mod lex {
    pub(super) use culprit_checks::sql_lint::{compact_sql, split_statement_spans, split_statements};
}
#[cfg(test)]
mod rewrite {
    pub(super) use culprit_checks::sql_lint::confirmed_statement_spans;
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
        let mut active = Vec::new();
        for (q, plan) in crate::analysis::support::check_queries_touching(
            self.snapshot,
            schema,
            table,
            self.profile.grammar(),
            self.plans,
        ) {
            if !crate::analysis::support::check_monitoring_query(q, plan)
                && !crate::analysis::query_is_history(self.snapshot, q)
                && column.is_none_or(|col| contains_identifier(&q.text, col, self.profile.grammar()))
            {
                active.push(q);
            }
        }
        crate::analysis::support::query_refs(&active)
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

pub fn lint_sql_in(
    snapshot: &Snapshot,
    sql: &str,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
) -> crate::Result<Vec<Finding>> {
    engine.require_owner(snapshot.server.engine.clone())?;
    let profile = engine.profile();
    let contribution = crate::engines::native_spec(engine.resolved()).sql_lint_contribution();
    let workload = SnapshotWorkload { snapshot, profile, plans: Some(plans) };
    let outcome =
        with_catalog(snapshot, |catalog| try_lint_sql_with(&CHECK_ID, catalog, sql, profile, contribution, &workload))
            .map_err(|refusal| Error::invalid(refusal.to_string()))?;
    Ok(outcome.findings.into_iter().map(Finding::from).collect())
}

pub fn apply_sql_fixes_in(
    snapshot: &Snapshot,
    sql: &str,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
) -> crate::Result<(String, usize)> {
    engine.require_owner(snapshot.server.engine.clone())?;
    let profile = engine.profile();
    let contribution = crate::engines::native_spec(engine.resolved()).sql_lint_contribution();
    let workload = SnapshotWorkload { snapshot, profile, plans: Some(plans) };
    with_catalog(snapshot, |catalog| {
        try_apply_sql_fixes_with(&CHECK_ID, catalog, sql, profile, contribution, &workload)
    })
    .map_err(|refusal| Error::invalid(refusal.to_string()))
}

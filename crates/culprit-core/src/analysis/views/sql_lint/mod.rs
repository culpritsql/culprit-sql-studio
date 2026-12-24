//! Offline migration and DDL SQL linter adapter over Core's snapshot and admitted engine contribution.

#[cfg(test)]
mod tests;

use std::sync::LazyLock;

use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_check_kit::sql_lint::{
    LintIndex, LintTable, SqlLintCatalog, SqlLintContribution, SqlLintLimitation, SqlLintRefusal, SqlLintWorkload,
};
use culprit_checks::sql_lint::{try_apply_sql_fixes_with, try_lint_sql_with, workload};
use culprit_model::{
    CheckId,
    engine_access::{CheckPlans, EngineAccess},
    error::Error,
};
#[cfg(test)]
mod alter_table {
    pub(super) use culprit_checks::sql_lint::normalized_base_type_with;
}
#[cfg(test)]
mod lex {
    pub(super) use culprit_check_kit::sql_lint::{compact_sql, split_statement_spans, split_statements};
}
#[cfg(test)]
mod rewrite {
    pub(super) use culprit_check_kit::sql_lint::try_confirmed_statement_spans;
}
use culprit_model::Profile;

static CHECK_ID: LazyLock<CheckId> = LazyLock::new(|| CheckId::parse("sql-lint").expect("declared check ID"));

fn catalog(snapshot: &Snapshot) -> SqlLintCatalog<'_> {
    SqlLintCatalog {
        server: &snapshot.server,
        tables: snapshot
            .tables
            .iter()
            .map(|table| LintTable::observed(&table.base, table.storage.as_ref().and_then(|s| s.planner_rows)))
            .collect(),
        indexes: snapshot.indexes.iter().map(|index| LintIndex::from(&index.base)).collect(),
        columns: &snapshot.columns,
    }
}

fn with_input<R>(
    snapshot: &Snapshot,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
    run: impl FnOnce(&SqlLintCatalog<'_>, &Profile, &SqlLintContribution, &dyn SqlLintWorkload) -> Result<R, SqlLintRefusal>,
) -> culprit_model::Result<R> {
    engine.require_owner(snapshot.server.engine.clone())?;
    let profile = engine.profile();
    let contribution = crate::engines::native_spec(engine.resolved()).sql_lint_contribution();
    let catalog = catalog(snapshot);
    let observed = workload::observe(&catalog, snapshot.workload.as_ref(), &snapshot.sources, profile, plans);
    run(&catalog, profile, contribution, &observed).map_err(|refusal| Error::invalid(refusal.to_string()))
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
    let outcome = with_input(snapshot, engine, plans, |catalog, profile, contribution, workload| {
        try_lint_sql_with(&CHECK_ID, catalog, sql, profile, contribution, workload)
    })?;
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
    with_input(snapshot, engine, plans, |catalog, profile, contribution, workload| {
        try_apply_sql_fixes_with(&CHECK_ID, catalog, sql, profile, contribution, workload)
    })
}

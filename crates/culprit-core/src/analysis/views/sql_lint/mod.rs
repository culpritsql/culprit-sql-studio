//! Offline migration and DDL SQL linter adapter over Core's snapshot and engine wording.

#[cfg(test)]
mod tests;

use std::sync::LazyLock;

use crate::engines::OnlineIndexDdlKind;
use crate::{CheckId, CheckPlans, EngineAccess, Finding, SnapshotDraft as Snapshot};
use culprit_check_kit::Words;
#[cfg(test)]
use culprit_checks::sql_lint::table_size_label;
use culprit_checks::sql_lint::{
    LintIndex, LintTable, SqlLintCatalog, SqlLintWording, SqlLintWorkload, apply_sql_fixes_with, contains_identifier,
    lint_sql_with,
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
use culprit_model::finding::QueryRef;
use culprit_model::{Fix, Profile, t};
use culprit_mysql_knowledge::sql_lint as mysql_ddl;

static CHECK_ID: LazyLock<CheckId> = LazyLock::new(|| CheckId::parse("sql-lint").expect("declared check ID"));

fn drop_index_concurrent_words(
    index: &str,
    table_name: &str,
    qual: &str,
    size: &str,
    sql: &str,
    edit: Option<String>,
) -> Words {
    Words {
        title: t!("view.sql_lint.drop_index.postgres.title", index = index, table = table_name, size = size),
        summary: t!("view.sql_lint.drop_index.postgres.summary", sql = sql, index = index, table = qual, size = size),
        fix: Some(Fix {
            summary: t!("view.sql_lint.drop_index.postgres.fix"),
            sql: edit,
            cost: Some(t!("view.sql_lint.drop_index.postgres.cost")),
        }),
        verify: vec![t!("view.sql_lint.drop_index.postgres.verify")],
        ..Default::default()
    }
}

fn create_index_words(
    online_ddl: OnlineIndexDdlKind,
    name: &str,
    qual: &str,
    size: &str,
    sql: &str,
    fix_sql: Option<String>,
) -> Words {
    let mut words = Words {
        impact_label: size.to_owned(),
        verify: vec![t!("view.sql_lint.create_index.verify")],
        ..Default::default()
    };
    match online_ddl {
        OnlineIndexDdlKind::Concurrently => {
            words.title = t!("view.sql_lint.create_index.postgres.title", table = name, size = size);
            words.summary = t!("view.sql_lint.create_index.postgres.summary", sql = sql, table = qual, size = size);
            words.fix = Some(Fix {
                summary: t!("view.sql_lint.create_index.postgres.fix"),
                sql: fix_sql,
                cost: Some(t!("view.sql_lint.create_index.postgres.cost")),
            });
        }
        OnlineIndexDdlKind::OnlineOn => {
            words.title = t!("view.sql_lint.create_index.mssql.title", table = name, size = size);
            words.summary = t!("view.sql_lint.create_index.mssql.summary", sql = sql, table = qual, size = size);
            words.fix = Some(Fix {
                summary: t!("view.sql_lint.create_index.mssql.fix"),
                sql: fix_sql,
                cost: Some(t!("view.sql_lint.create_index.mssql.cost")),
            });
        }
        OnlineIndexDdlKind::InplaceLockNone => {
            return mysql_ddl::create_index_words(name, qual, size, sql, fix_sql);
        }
        OnlineIndexDdlKind::None => {}
    }
    words
}

fn sql_lint_wording() -> SqlLintWording {
    SqlLintWording {
        uses_online_ddl: mysql_ddl::uses_online_ddl,
        create_options: mysql_ddl::CREATE_OPTIONS,
        alter_options: mysql_ddl::ALTER_OPTIONS,
        online_ddl_rule: "mysql-online-ddl",
        alter_table_words: mysql_ddl::alter_table_words,
        drop_index_inplace_words: mysql_ddl::drop_index_words,
        drop_index_concurrent_words,
        create_index_words,
    }
}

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
    let workload = SnapshotWorkload { snapshot, profile, plans: Some(plans) };
    let findings = with_catalog(snapshot, |catalog| {
        lint_sql_with(&CHECK_ID, catalog, sql, profile, sql_lint_wording(), &workload)
    });
    Ok(findings.into_iter().map(Finding::from).collect())
}

pub fn apply_sql_fixes_in(
    snapshot: &Snapshot,
    sql: &str,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
) -> crate::Result<(String, usize)> {
    engine.require_owner(snapshot.server.engine.clone())?;
    let profile = engine.profile();
    let workload = SnapshotWorkload { snapshot, profile, plans: Some(plans) };
    Ok(with_catalog(snapshot, |catalog| {
        apply_sql_fixes_with(&CHECK_ID, catalog, sql, profile, sql_lint_wording(), &workload)
    }))
}

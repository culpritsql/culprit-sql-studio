//! Offline migration and DDL SQL linter against a saved [`Snapshot`].
//!
//! Checks a proposed migration script or DDL statement against the real table sizes, row counts, indexes and column
//! types in a saved snapshot without touching the database:
//! - Blocking `CREATE INDEX` without `CONCURRENTLY` (PostgreSQL) or `ONLINE = ON` (SQL Server) on large tables.
//! - `ALTER TABLE ... ADD FOREIGN KEY` where the referencing columns have no supporting index in the snapshot (or in
//!   the migration itself) or have a column type mismatch with the referenced parent column.
//! - `ALTER TABLE` operations that hold `ACCESS EXCLUSIVE` / schema-modification locks while scanning or rewriting a
//!   large table (`ALTER COLUMN ... TYPE`, `SET NOT NULL`).

mod alter_table;
mod index_ddl;
mod lex;
mod rewrite;
mod target;
#[cfg(test)]
mod tests;

use culprit_core::{
    CheckPlans, EngineAccess, Finding, FindingCause, Metric, Profile, QueryStat, Snapshot, StatementEvidence,
    TableStat, Unit, format, t,
};

use alter_table::{check_alter_table, collect_validated_constraint_tables};
use index_ddl::{
    check_concurrent_in_tx, check_create_index, check_drop_or_truncate, check_maintenance, collect_script_indexes,
};
use lex::{split_statement_spans, split_statements, tokenize};
use rewrite::{RewriteInput, confirmed_statement_spans};

pub(super) const LARGE_TABLE_ROWS: f64 = 100_000.0;
pub(super) const HIGH_TABLE_ROWS: f64 = 1_000_000.0;
pub(super) const MB: f64 = 1024.0 * 1024.0;
pub(super) const GB: f64 = 1024.0 * MB;
pub(super) const LARGE_TABLE_BYTES: f64 = 100.0 * MB;

pub(super) struct ScriptContext<'a> {
    pub(super) created_indexes: &'a [(String, Vec<String>)],
    pub(super) validated_tables: &'a [String],
    pub(super) in_transaction: bool,
    pub(super) profile: &'a Profile,
    pub(super) monitoring: &'a dyn Fn(&QueryStat) -> culprit_core::Result<bool>,
}

/// Lint one or more SQL statements (such as a migration file) against the catalog and table sizes in `snapshot`.
pub fn lint_sql(snapshot: &Snapshot, sql: &str) -> Vec<Finding> {
    lint_sql_with(snapshot, sql, snapshot.server.engine.spec(), &|query| Ok(crate::support::is_monitoring_query(query)))
        .expect("legacy linting does not admit plans")
}

pub fn lint_sql_in(
    snapshot: &Snapshot,
    sql: &str,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
) -> culprit_core::Result<Vec<Finding>> {
    engine.require_owner(snapshot.server.engine)?;
    lint_sql_with(snapshot, sql, engine.profile(), &|query| monitoring_query_in(query, plans))
}

fn monitoring_query_in(query: &QueryStat, plans: CheckPlans<'_>) -> culprit_core::Result<bool> {
    let Some(plan) = &query.plan else { return Ok(crate::support::is_monitoring_text(&query.text)) };
    let input = crate::views::plan_advice::plan_input(plan, Some(plans))?;
    Ok(crate::support::is_monitoring_query_in(query, input))
}

fn lint_sql_with(
    snapshot: &Snapshot,
    sql: &str,
    profile: &Profile,
    monitoring: &dyn Fn(&QueryStat) -> culprit_core::Result<bool>,
) -> culprit_core::Result<Vec<Finding>> {
    let grammar = profile.grammar();
    let spans = split_statement_spans(sql, grammar);
    let confirmed_spans = confirmed_statement_spans(sql, grammar);
    let statements: Vec<String> = spans.iter().map(|span| span.statement.clone()).collect();
    let created_indexes = collect_script_indexes(&statements, grammar);
    let validated_tables = collect_validated_constraint_tables(&statements, grammar);
    let mut findings = Vec::new();
    let mut in_transaction = false;
    let (mut previous, mut utf16, mut line) = (0, 0, 1);
    for span in &spans {
        let prefix = &sql[previous..span.start];
        utf16 += prefix.encode_utf16().count();
        line += prefix.bytes().filter(|byte| *byte == b'\n').count();
        previous = span.start;
        let source = &sql[span.start..span.end];
        let evidence =
            StatementEvidence { sql: source.into(), start: utf16, end: utf16 + source.encode_utf16().count(), line };
        let first = findings.len();
        let ctx = ScriptContext {
            created_indexes: &created_indexes,
            validated_tables: &validated_tables,
            in_transaction,
            profile,
            monitoring,
        };
        let rewrite = RewriteInput::read_in(profile, sql, span, &confirmed_spans);
        lint_single_statement(snapshot, &span.statement, &rewrite, &ctx, &mut in_transaction, &mut findings)?;
        for finding in &mut findings[first..] {
            finding.facts.statement = Some(evidence.clone());
        }
    }
    Ok(findings)
}

/// Apply all safe DDL auto-fixes (`Fix.sql`) recommended by [`lint_sql`] to `sql`, returning `(rewritten_sql, fixes_applied)`.
pub fn apply_sql_fixes(snapshot: &Snapshot, sql: &str) -> (String, usize) {
    apply_sql_fixes_with(snapshot, sql, snapshot.server.engine.spec(), &|query| {
        Ok(crate::support::is_monitoring_query(query))
    })
    .expect("legacy linting does not admit plans")
}

pub fn apply_sql_fixes_in(
    snapshot: &Snapshot,
    sql: &str,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
) -> culprit_core::Result<(String, usize)> {
    engine.require_owner(snapshot.server.engine)?;
    apply_sql_fixes_with(snapshot, sql, engine.profile(), &|query| monitoring_query_in(query, plans))
}

fn apply_sql_fixes_with(
    snapshot: &Snapshot,
    sql: &str,
    profile: &Profile,
    monitoring: &dyn Fn(&QueryStat) -> culprit_core::Result<bool>,
) -> culprit_core::Result<(String, usize)> {
    let grammar = profile.grammar();
    let spans = split_statement_spans(sql, grammar);
    if spans.is_empty() {
        return Ok((sql.to_string(), 0));
    }
    let statements: Vec<String> = spans.iter().map(|span| span.statement.clone()).collect();
    let mut created_indexes = collect_script_indexes(&statements, grammar);
    let validated_tables = collect_validated_constraint_tables(&statements, grammar);

    let confirmed_spans = confirmed_statement_spans(sql, grammar);
    let mut out = String::with_capacity(sql.len() + 128);
    let mut last_pos = 0usize;
    let mut applied = 0usize;
    let mut in_transaction = false;

    for span in &spans {
        let mut stmt_findings = Vec::new();
        {
            let ctx = ScriptContext {
                created_indexes: &created_indexes,
                validated_tables: &validated_tables,
                in_transaction,
                profile,
                monitoring,
            };
            let rewrite = RewriteInput::read_in(profile, sql, span, &confirmed_spans);
            lint_single_statement(snapshot, &span.statement, &rewrite, &ctx, &mut in_transaction, &mut stmt_findings)?;
        }

        out.push_str(&sql[last_pos..span.start]);

        let mut emitted_fk_fixes = Vec::<String>::new();
        for f in &stmt_findings {
            if f.facts.cause == Some(FindingCause::ForeignKeyIndex)
                && !(in_transaction
                    && profile.online_index_ddl() == culprit_core::engines::OnlineIndexDdlKind::PostgresConcurrently)
                && let Some(fix_sql) = f.fix.as_ref().and_then(|fix| fix.sql.as_deref())
            {
                let trimmed = fix_sql.trim();
                if !emitted_fk_fixes.iter().any(|prev| prev == trimmed) {
                    out.push_str(trimmed);
                    out.push('\n');
                    created_indexes.extend(collect_script_indexes(&split_statements(trimmed, grammar), grammar));
                    emitted_fk_fixes.push(trimmed.to_string());
                    applied += 1;
                }
            }
        }

        let replacements: Vec<&str> = stmt_findings
            .iter()
            .filter(|f| f.facts.cause != Some(FindingCause::ForeignKeyIndex))
            .filter_map(|f| f.fix.as_ref().and_then(|fix| fix.sql.as_deref()))
            .collect();

        if let [rep_sql] = replacements.as_slice() {
            out.push_str(rep_sql);
            applied += 1;
        } else {
            out.push_str(&sql[span.start..span.end]);
        }
        last_pos = span.end;
    }
    out.push_str(&sql[last_pos..]);
    Ok((out, applied))
}

fn lint_single_statement(
    snapshot: &Snapshot,
    stmt: &str,
    rewrite: &RewriteInput<'_>,
    ctx: &ScriptContext<'_>,
    in_transaction: &mut bool,
    findings: &mut Vec<Finding>,
) -> culprit_core::Result<()> {
    let Some(tokens) = tokenize(stmt, ctx.profile.grammar()) else { return Ok(()) };
    if tokens.is_empty() {
        return Ok(());
    }
    let upper: Vec<String> = tokens.iter().map(|t| t.to_ascii_uppercase()).collect();
    if is_transaction_begin(&upper) {
        *in_transaction = true;
        return Ok(());
    }
    if is_transaction_end(&upper) {
        *in_transaction = false;
        return Ok(());
    }
    check_concurrent_in_tx(ctx.profile, stmt, &tokens, &upper, *in_transaction, findings);
    check_create_index(snapshot, stmt, &tokens, rewrite.accepted.as_ref(), ctx, findings);
    check_drop_or_truncate(snapshot, stmt, &tokens, &upper, rewrite.accepted.as_ref(), ctx, findings)?;
    check_maintenance(snapshot, stmt, &tokens, &upper, rewrite.accepted.as_ref(), ctx, findings);
    check_alter_table(snapshot, stmt, &tokens, rewrite, ctx, findings)
}

fn is_transaction_begin(upper: &[String]) -> bool {
    (upper.first().map(String::as_str) == Some("BEGIN")
        && matches!(
            upper.get(1).map(String::as_str),
            None | Some(
                "WORK"
                    | "TRANSACTION"
                    | "TRAN"
                    | "ISOLATION"
                    | "READ"
                    | "DEFERRABLE"
                    | "NOT"
                    | "DEFERRED"
                    | "IMMEDIATE"
                    | "EXCLUSIVE"
                    | "DISTRIBUTED"
            )
        ))
        || (upper.first().map(String::as_str) == Some("START")
            && upper.get(1).map(String::as_str) == Some("TRANSACTION"))
}

fn is_transaction_end(upper: &[String]) -> bool {
    matches!(upper.first().map(String::as_str), Some("COMMIT" | "ROLLBACK" | "END"))
}

pub(super) fn unquote_ident(raw: &str) -> String {
    culprit_core::sql::unquote_identifier(raw)
}

/// Whether `table` on `snapshot` supports `CREATE/DROP/REINDEX ... CONCURRENTLY`.
/// Delegates to [`culprit_core::Profile::table_dialect`] so ordinary PostgreSQL tables require `CONCURRENTLY` while
/// TimescaleDB-managed hypertables and chunks (and non-PostgreSQL engines) do not.
pub(super) fn supports_concurrent_index(profile: &Profile, table: Option<&TableStat>) -> bool {
    profile.table_dialect(table.and_then(|t| t.kind.as_deref())).drop_index("", "t", "i").contains("CONCURRENTLY")
}

pub(super) fn find_table<'a>(snapshot: &'a Snapshot, raw: &str) -> Option<&'a TableStat> {
    snapshot.tables.iter().find(|t| table_matches(t, raw))
}

pub(super) fn table_matches(table: &TableStat, raw: &str) -> bool {
    if let Some(parts) = culprit_core::sql::identifier_parts(raw) {
        return match parts.as_slice() {
            [.., schema, name] => table.schema.eq_ignore_ascii_case(schema) && table.name.eq_ignore_ascii_case(name),
            [name] => table.name.eq_ignore_ascii_case(name),
            [] => false,
        };
    }
    let cleaned = unquote_ident(raw);
    if let Some((schema, name)) = cleaned.rsplit_once('.') {
        table.schema.eq_ignore_ascii_case(schema) && table.name.eq_ignore_ascii_case(name)
    } else {
        table.name.eq_ignore_ascii_case(&cleaned)
    }
}

pub(super) fn is_large_table(t: &TableStat) -> bool {
    table_rows(t) >= LARGE_TABLE_ROWS || table_bytes(t) >= LARGE_TABLE_BYTES
}

pub(super) fn table_rows(t: &TableStat) -> f64 {
    t.rows.or_else(|| t.storage.as_ref().and_then(|s| s.planner_rows)).unwrap_or(0.0)
}

pub(super) fn table_bytes(t: &TableStat) -> f64 {
    t.total_bytes.or(t.data_bytes).unwrap_or(0.0)
}

pub(super) fn table_size_label(rows: f64, bytes: f64) -> String {
    match (rows > 0.0, bytes > 0.0) {
        (true, true) => t!("view.sql_lint.size.rows_bytes", rows = format::count(rows), size = format::bytes(bytes)),
        (true, false) => t!("view.sql_lint.size.rows", rows = format::count(rows)),
        (false, true) => format::bytes(bytes),
        (false, false) => t!("view.sql_lint.size.unknown"),
    }
}

pub(super) fn push_table_metrics(f: &mut Finding, rows: f64, bytes: f64) {
    if rows > 0.0 {
        f.metrics.push(Metric::said(culprit_core::key!("view.sql_lint.metric.rows"), rows, Unit::Rows));
    }
    if bytes > 0.0 {
        f.metrics.push(Metric::said(culprit_core::key!("view.sql_lint.metric.size"), bytes, Unit::Bytes));
    }
}

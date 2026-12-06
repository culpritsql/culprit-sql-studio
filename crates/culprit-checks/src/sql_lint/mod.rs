//! Offline migration and DDL SQL linter against an admitted catalog and workload.
//!
//! Checks a proposed migration script or DDL statement against the real table sizes, row counts, indexes and column
//! types without touching the database:
//! - Blocking `CREATE INDEX` without online DDL options on large tables.
//! - `ALTER TABLE ... ADD FOREIGN KEY` where the referencing columns have no supporting index in the snapshot (or in
//!   the migration itself) or have a column type mismatch with the referenced parent column.
//! - `ALTER TABLE` operations that hold exclusive locks while scanning or rewriting a large table (`ALTER COLUMN ...
//!   TYPE`, `SET NOT NULL`).

mod alter_table;
mod index_ddl;
pub(crate) mod lex;
mod rewrite;
mod target;
#[cfg(test)]
mod tests;

use culprit_check_kit::{Applicability, Check, CheckDecl, Scan, Words};
use culprit_model::catalog::ColumnInfo;
use culprit_model::finding::{
    Category, Confidence, Finding, FindingCause, FindingFacts, Impact, QueryRef, StatementEvidence, Subject,
};
use culprit_model::{
    CheckId, FindingId, Metric, OnlineIndexDdlKind, Profile, Result, ServerInfo, Severity, Unit, format, key, t,
};

pub use alter_table::normalized_base_type;
use alter_table::{check_alter_table, collect_validated_constraint_tables};
use index_ddl::{
    check_concurrent_in_tx, check_create_index, check_drop_or_truncate, check_maintenance, collect_script_indexes,
};
use lex::tokenize;
pub use lex::{StatementSpan, compact_sql, contains_identifier, split_statement_spans, split_statements};
use rewrite::RewriteInput;
pub use rewrite::confirmed_statement_spans;

pub(super) const LARGE_TABLE_ROWS: f64 = 100_000.0;
pub(super) const HIGH_TABLE_ROWS: f64 = 1_000_000.0;
pub(super) const MB: f64 = 1024.0 * 1024.0;
pub(super) const GB: f64 = 1024.0 * MB;
pub(super) const LARGE_TABLE_BYTES: f64 = 100.0 * MB;

/// Borrowed table catalog metadata read by DDL lint rules.
#[derive(Clone, Copy)]
pub struct LintTable<'a> {
    pub schema: &'a str,
    pub name: &'a str,
    pub rows: Option<f64>,
    pub planner_rows: Option<f64>,
    pub total_bytes: Option<f64>,
    pub data_bytes: Option<f64>,
    pub kind: Option<&'a str>,
}

impl LintTable<'_> {
    pub fn qualified(&self) -> String {
        format!("{}.{}", self.schema, self.name)
    }
}

/// Borrowed index catalog metadata read by DDL lint rules.
#[derive(Clone, Copy)]
pub struct LintIndex<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub columns: &'a [String],
    pub is_disabled: bool,
}

/// Borrowed catalog view over either a portable `SnapshotBase` or a host-projected snapshot.
pub struct SqlLintCatalog<'a> {
    pub server: &'a ServerInfo,
    pub tables: &'a [LintTable<'a>],
    pub indexes: &'a [LintIndex<'a>],
    pub columns: &'a [ColumnInfo],
}

impl<'a> SqlLintCatalog<'a> {
    pub(super) fn table(&self, schema: &str, name: &str) -> Option<&LintTable<'a>> {
        self.tables.iter().find(|t| t.schema.eq_ignore_ascii_case(schema) && t.name.eq_ignore_ascii_case(name))
    }
}

/// Host-supplied workload queries that touch a catalog target.
pub trait SqlLintWorkload: Send + Sync {
    fn active_queries_touching(&self, schema: &str, table: &str, column: Option<&str>) -> Vec<QueryRef>;
}

/// Engine-supplied DDL wording and option helpers kept outside the portable check crate.
#[derive(Clone, Copy)]
pub struct SqlLintWording {
    pub uses_online_ddl: fn(&[String]) -> bool,
    pub create_options: &'static str,
    pub alter_options: &'static str,
    pub online_ddl_rule: &'static str,
    pub alter_table_words: fn(&str, &str, &str, &str, Option<String>) -> Words,
    pub drop_index_inplace_words: fn(&str, &str, &str, &str, &str, Option<String>) -> Words,
    pub drop_index_concurrent_words: fn(&str, &str, &str, &str, &str, Option<String>) -> Words,
    pub create_index_words: fn(OnlineIndexDdlKind, &str, &str, &str, &str, Option<String>) -> Words,
}

/// Declare the SQL linter as a Check Kit check.
pub fn declaration(id: CheckId) -> CheckDecl {
    let mut decl = CheckDecl::new(id, Category::Maintenance);
    decl.applicability = Applicability::All;
    decl
}

/// Declared Check Kit check running DDL linting against an admitted scan and proposed script.
pub struct SqlLintCheck<'a, W> {
    declaration: CheckDecl,
    sql: &'a str,
    wording: SqlLintWording,
    workload: W,
}

impl<'a, W: SqlLintWorkload> SqlLintCheck<'a, W> {
    pub fn new(id: CheckId, sql: &'a str, wording: SqlLintWording, workload: W) -> Self {
        Self { declaration: declaration(id), sql, wording, workload }
    }
}

impl<W: SqlLintWorkload> Check for SqlLintCheck<'_, W> {
    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn run(&self, scan: &Scan<'_>) -> Result<Vec<Finding>> {
        let fields = scan.base().fields();
        let tables: Vec<LintTable<'_>> = fields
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
        let indexes: Vec<LintIndex<'_>> = fields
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
            SqlLintCatalog { server: &fields.server, tables: &tables, indexes: &indexes, columns: &fields.columns };
        Ok(lint_sql_with(&self.declaration.id, &catalog, self.sql, scan.engine().spec(), self.wording, &self.workload))
    }
}

/// Maximum wire byte length permitted for a finding subject key (`<rule>:<subject>`).
pub const MAX_SUBJECT_KEY_BYTES: usize = 512;

/// Why a DDL lint rule skipped emitting a finding rather than panicking or truncating an untrusted name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqlLintLimitation {
    /// An identifier from the untrusted SQL statement was empty or whitespace-only after unquoting.
    EmptySubject { rule: &'static str },
    /// An identifier from the untrusted SQL statement contained a control character.
    ControlCharacterSubject { rule: &'static str },
    /// The formatted finding subject key exceeded [`MAX_SUBJECT_KEY_BYTES`].
    OversizedSubject { rule: &'static str, bytes: usize, max_bytes: usize },
    /// The formatted finding ID was rejected by the wire ID contract.
    InvalidSubject { rule: &'static str },
}

/// Admitted DDL lint findings paired with typed limitations for any skipped findings.
#[derive(Clone, Debug, Default)]
pub struct SqlLintOutcome {
    pub findings: Vec<Finding>,
    pub limitations: Vec<SqlLintLimitation>,
}

pub(super) enum LintSubject<'a> {
    Single(&'a str),
    Qualified(&'a str, &'a str),
    Named(&'a str, &'a str),
}

impl<'a> LintSubject<'a> {
    fn validate(&self, rule: &'static str) -> std::result::Result<String, SqlLintLimitation> {
        let parts: [&str; 2] = match *self {
            Self::Single(a) => [a, "ok"],
            Self::Qualified(a, b) | Self::Named(a, b) => [a, b],
        };
        let count = match *self {
            Self::Single(_) => 1,
            Self::Qualified(_, _) | Self::Named(_, _) => 2,
        };
        for part in &parts[..count] {
            if part.trim().is_empty() {
                return Err(SqlLintLimitation::EmptySubject { rule });
            }
            if part.chars().any(char::is_control) {
                return Err(SqlLintLimitation::ControlCharacterSubject { rule });
            }
        }
        let key = match *self {
            Self::Single(a) => format!("{rule}:{a}"),
            Self::Qualified(a, b) => format!("{rule}:{a}.{b}"),
            Self::Named(a, b) => format!("{rule}:{a}:{b}"),
        };
        if key.len() > MAX_SUBJECT_KEY_BYTES {
            return Err(SqlLintLimitation::OversizedSubject {
                rule,
                bytes: key.len(),
                max_bytes: MAX_SUBJECT_KEY_BYTES,
            });
        }
        Ok(key)
    }
}

pub(super) fn lint_finding(
    check_id: &CheckId,
    rule: &'static str,
    subject_key: LintSubject<'_>,
    category: Category,
    subject: Subject,
    limitations: &mut Vec<SqlLintLimitation>,
) -> Option<Finding> {
    let key = match subject_key.validate(rule) {
        Ok(key) => key,
        Err(limitation) => {
            limitations.push(limitation);
            return None;
        }
    };
    let Ok(id) = FindingId::new(check_id, &key) else {
        limitations.push(SqlLintLimitation::InvalidSubject { rule });
        return None;
    };
    Some(Finding {
        id,
        check: check_id.clone(),
        category,
        severity: Severity::Low,
        actionability: Default::default(),
        confidence: Confidence::Medium,
        title: String::new(),
        summary: String::new(),
        subject,
        impact: Impact::default(),
        metrics: Vec::new(),
        queries: Vec::new(),
        fix: None,
        verify: Vec::new(),
        verification_basis: Default::default(),
        caveats: Vec::new(),
        last_seen: None,
        inactive: false,
        facts: FindingFacts::default(),
    })
}

pub(super) struct ScriptContext<'a> {
    pub(super) check_id: &'a CheckId,
    pub(super) created_indexes: &'a [(String, Vec<String>)],
    pub(super) validated_tables: &'a [String],
    pub(super) in_transaction: bool,
    pub(super) profile: &'a Profile,
    pub(super) wording: SqlLintWording,
    pub(super) workload: &'a dyn SqlLintWorkload,
}

pub fn lint_sql_with(
    check_id: &CheckId,
    catalog: &SqlLintCatalog<'_>,
    sql: &str,
    profile: &Profile,
    wording: SqlLintWording,
    workload: &dyn SqlLintWorkload,
) -> Vec<Finding> {
    lint_sql_outcome_with(check_id, catalog, sql, profile, wording, workload).findings
}

pub fn lint_sql_outcome_with(
    check_id: &CheckId,
    catalog: &SqlLintCatalog<'_>,
    sql: &str,
    profile: &Profile,
    wording: SqlLintWording,
    workload: &dyn SqlLintWorkload,
) -> SqlLintOutcome {
    let grammar = profile.grammar();
    let spans = split_statement_spans(sql, grammar);
    let confirmed_spans = confirmed_statement_spans(sql, grammar);
    let statements: Vec<String> = spans.iter().map(|span| span.statement.clone()).collect();
    let created_indexes = collect_script_indexes(&statements, grammar);
    let validated_tables = collect_validated_constraint_tables(&statements, grammar);
    let mut outcome = SqlLintOutcome::default();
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
        let first = outcome.findings.len();
        let ctx = ScriptContext {
            check_id,
            created_indexes: &created_indexes,
            validated_tables: &validated_tables,
            in_transaction,
            profile,
            wording,
            workload,
        };
        let rewrite = RewriteInput::read_in(profile, sql, span, &confirmed_spans);
        lint_single_statement(catalog, &span.statement, &rewrite, &ctx, &mut in_transaction, &mut outcome);
        for finding in &mut outcome.findings[first..] {
            finding.facts.statement = Some(evidence.clone());
        }
    }
    outcome
}

pub fn apply_sql_fixes_with(
    check_id: &CheckId,
    catalog: &SqlLintCatalog<'_>,
    sql: &str,
    profile: &Profile,
    wording: SqlLintWording,
    workload: &dyn SqlLintWorkload,
) -> (String, usize) {
    let grammar = profile.grammar();
    let spans = split_statement_spans(sql, grammar);
    if spans.is_empty() {
        return (sql.to_string(), 0);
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
        let mut stmt_outcome = SqlLintOutcome::default();
        {
            let ctx = ScriptContext {
                check_id,
                created_indexes: &created_indexes,
                validated_tables: &validated_tables,
                in_transaction,
                profile,
                wording,
                workload,
            };
            let rewrite = RewriteInput::read_in(profile, sql, span, &confirmed_spans);
            lint_single_statement(catalog, &span.statement, &rewrite, &ctx, &mut in_transaction, &mut stmt_outcome);
        }
        let stmt_findings = stmt_outcome.findings;

        out.push_str(&sql[last_pos..span.start]);

        let mut emitted_fk_fixes = Vec::<String>::new();
        for f in &stmt_findings {
            if f.facts.cause == Some(FindingCause::ForeignKeyIndex)
                && !(in_transaction && profile.online_index_ddl() == OnlineIndexDdlKind::Concurrently)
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
    (out, applied)
}

fn lint_single_statement(
    catalog: &SqlLintCatalog<'_>,
    stmt: &str,
    rewrite: &RewriteInput<'_>,
    ctx: &ScriptContext<'_>,
    in_transaction: &mut bool,
    outcome: &mut SqlLintOutcome,
) {
    let Some(tokens) = tokenize(stmt, ctx.profile.grammar()) else { return };
    if tokens.is_empty() {
        return;
    }
    let upper: Vec<String> = tokens.iter().map(|t| t.to_ascii_uppercase()).collect();
    if is_transaction_begin(&upper) {
        *in_transaction = true;
        return;
    }
    if is_transaction_end(&upper) {
        *in_transaction = false;
        return;
    }
    check_concurrent_in_tx(ctx, stmt, &tokens, &upper, *in_transaction, outcome);
    check_create_index(catalog, stmt, &tokens, rewrite.accepted.as_ref(), ctx, outcome);
    check_drop_or_truncate(catalog, stmt, &tokens, &upper, rewrite.accepted.as_ref(), ctx, outcome);
    check_maintenance(catalog, stmt, &tokens, &upper, rewrite.accepted.as_ref(), ctx, outcome);
    check_alter_table(catalog, stmt, &tokens, rewrite, ctx, outcome);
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
    culprit_model::sql::lexer::unquote_identifier(raw)
}

/// Whether `table` supports `CREATE/DROP/REINDEX ... CONCURRENTLY`.
pub(super) fn supports_concurrent_index(profile: &Profile, table: Option<&LintTable<'_>>) -> bool {
    let dialect = profile.table_dialect(table.and_then(|table| table.kind));
    dialect.drop_index("", "t", "i").contains("CONCURRENTLY")
}

pub(super) fn find_table<'a>(catalog: &'a SqlLintCatalog<'a>, raw: &str) -> Option<&'a LintTable<'a>> {
    catalog.tables.iter().find(|t| table_matches(t, raw))
}

pub(super) fn table_matches(table: &LintTable<'_>, raw: &str) -> bool {
    if let Some(parts) = culprit_model::sql::identifier_parts(raw) {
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

pub(super) fn is_large_table(t: &LintTable<'_>) -> bool {
    table_rows(t) >= LARGE_TABLE_ROWS || table_bytes(t) >= LARGE_TABLE_BYTES
}

pub(super) fn table_rows(t: &LintTable<'_>) -> f64 {
    t.rows.or(t.planner_rows).unwrap_or(0.0)
}

pub(super) fn table_bytes(t: &LintTable<'_>) -> f64 {
    t.total_bytes.or(t.data_bytes).unwrap_or(0.0)
}

pub fn table_size_label(rows: f64, bytes: f64) -> String {
    match (rows > 0.0, bytes > 0.0) {
        (true, true) => t!("view.sql_lint.size.rows_bytes", rows = format::count(rows), size = format::bytes(bytes)),
        (true, false) => t!("view.sql_lint.size.rows", rows = format::count(rows)),
        (false, true) => format::bytes(bytes),
        (false, false) => t!("view.sql_lint.size.unknown"),
    }
}

pub(super) fn push_table_metrics(f: &mut Finding, rows: f64, bytes: f64) {
    if rows > 0.0 {
        f.metrics.push(Metric::said(key!("view.sql_lint.metric.rows"), rows, Unit::Rows));
    }
    if bytes > 0.0 {
        f.metrics.push(Metric::said(key!("view.sql_lint.metric.size"), bytes, Unit::Bytes));
    }
}

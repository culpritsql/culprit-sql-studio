//! Offline migration and DDL SQL linter against an admitted catalog, workload, and engine contributions.
//!
//! Portable rules cover cross-engine DDL risks (`DROP TABLE`/`DROP COLUMN`/`RENAME` workload breaks, `TRUNCATE` on
//! large tables, `ADD COLUMN ... NOT NULL` without default, volatile defaults, unindexed foreign keys, foreign-key
//! column type mismatches, and table-rewriting type changes). Single-engine DDL rules, syntax variants, and wording
//! are supplied by the admitted engine through [`SqlLintContribution`].

mod alter_table;
mod index_ddl;
pub(crate) mod lex;
pub mod rewrite;
pub mod target;
#[cfg(test)]
mod tests;

use std::any::Any;
use std::cell::OnceCell;
use std::fmt;

use culprit_model::catalog::ColumnInfo;
use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{
    Category, Confidence, Finding, FindingCause, FindingFacts, Impact, QueryRef, StatementEvidence, Subject,
};
use culprit_model::{CheckId, FindingId, Metric, Profile, ServerInfo, Severity, Unit, format, key, t};

use alter_table::check_alter_table;
pub use alter_table::{normalized_base_type, normalized_base_type_with};
use index_ddl::{check_drop_or_truncate, collect_script_indexes, collect_statement_indexes};
pub use lex::{
    StatementSpan, TokenizeError, clean_identifier_for_grammar, compact_sql, contains_identifier,
    identifier_parts_for_grammar, parse_paren_list, split_statement_spans, split_statements, split_top_level_commas,
    tokenize, try_contains_identifier, try_split_statement_spans, try_tokenize, try_tokenize_bounded,
    unquote_ident_for_grammar,
};
pub use rewrite::{
    AcceptedSpan, ConfirmedStatement, CursorToken, RewriteCursor, SourceName, confirmed_statement_spans,
    try_confirmed_statement_spans,
};
pub use target::{established_index, established_table};

pub const LARGE_TABLE_ROWS: f64 = 100_000.0;
pub const HIGH_TABLE_ROWS: f64 = 1_000_000.0;
pub const MB: f64 = 1024.0 * 1024.0;
pub const GB: f64 = 1024.0 * MB;
pub const LARGE_TABLE_BYTES: f64 = 100.0 * MB;

/// Maximum untrusted SQL script byte length accepted for DDL linting and lexical scanning.
pub const MAX_LINT_SQL_BYTES: usize = culprit_model::sql::lexer::MAX_SQL_BYTES;

/// Maximum statements accepted in a single DDL script before refusing unbounded allocation.
pub const MAX_LINT_STATEMENTS: usize = culprit_model::sql::lexer::MAX_SQL_STATEMENTS;

/// Maximum tokens accepted per DDL statement before refusing unbounded allocation.
pub const MAX_LINT_TOKENS_PER_STATEMENT: usize = 16_384;

/// Maximum wire byte length permitted for a finding subject key (`<rule>:<subject>`).
pub const MAX_SUBJECT_KEY_BYTES: usize = 512;

/// Pre-tokenized statement shared across single-pass script analysis and engine-contributed rules.
pub struct ScriptTokens {
    pub tokens: Vec<String>,
    pub upper: Vec<String>,
}

/// Typed refusal returned when untrusted SQL exceeds the linter's input bound before any lexing runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqlLintRefusal {
    InputTooLarge { bytes: usize, max_bytes: usize },
    TooManyStatements { max_statements: usize },
}

impl fmt::Display for SqlLintRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InputTooLarge { bytes, max_bytes } => {
                write!(f, "SQL script size ({bytes} bytes) exceeds the {max_bytes}-byte lint limit")
            }
            Self::TooManyStatements { max_statements } => {
                write!(f, "SQL script exceeds the {max_statements}-statement lint limit")
            }
        }
    }
}

impl std::error::Error for SqlLintRefusal {}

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
    pub fn table(&self, schema: &str, name: &str) -> Option<&LintTable<'a>> {
        self.tables.iter().find(|t| t.schema.eq_ignore_ascii_case(schema) && t.name.eq_ignore_ascii_case(name))
    }
}

/// Host-supplied workload queries that touch a catalog target.
pub trait SqlLintWorkload: Send + Sync {
    fn active_queries_touching(&self, schema: &str, table: &str, column: Option<&str>) -> Vec<QueryRef>;

    fn active_queries_touching_with_limitations(
        &self,
        schema: &str,
        table: &str,
        column: Option<&str>,
        _limitations: &mut Vec<SqlLintLimitation>,
    ) -> Vec<QueryRef> {
        self.active_queries_touching(schema, table, column)
    }
}

/// Statement-level rule supplied by an engine owner.
pub type StatementLintRule = fn(&LintStatementContext<'_>, &mut SqlLintOutcome);

/// Per-clause `ALTER TABLE` rule supplied by an engine owner (runs on large tables after portable clause rules).
pub type AlterClauseLintRule = fn(&AlterTableRuleContext<'_>, &[String], &[String], bool, &mut SqlLintOutcome);

/// Whole-statement `ALTER TABLE` rule supplied by an engine owner (runs after all clauses of the statement).
pub type AlterTablePostRule = fn(&AlterTableRuleContext<'_>, &mut SqlLintOutcome);

/// Engine-declared DDL syntax facts, type aliases, and single-engine lint rules.
#[derive(Clone, Copy)]
pub struct SqlLintContribution {
    /// Additional column-definition keywords that supply a value for existing rows.
    pub auto_generated_column_keywords: &'static [&'static str],
    /// Engine-native volatile functions in column `DEFAULT` expressions that force a table rewrite.
    pub volatile_default_functions: &'static [&'static str],
    /// Engine-specific column type aliases normalized before comparing FK parent/child types.
    pub type_aliases: &'static [(&'static str, &'static str)],
    /// Engine-specific type-spec aliases normalized before checking metadata-only type widening.
    pub type_spec_aliases: &'static [(&'static str, &'static str)],
    /// Engine-specific keywords after `ALTER TABLE ... ADD` that start non-column clauses.
    pub non_column_add_keywords: &'static [&'static str],
    /// Engine-specific index modifier keywords accepted after `ALTER TABLE ... ADD` (besides `UNIQUE`).
    pub alter_add_index_modifiers: &'static [&'static str],
    /// Engine-specific index keywords accepted after `ALTER TABLE ... ADD [modifier]` (besides `INDEX`).
    pub alter_add_index_keywords: &'static [&'static str],
    /// Engine-specific trailing clause keywords that terminate a column type specification in `ALTER TABLE`.
    pub column_type_terminators: &'static [&'static str],
    /// Engine-specific keywords accepted immediately after `BEGIN` to start a transaction block.
    pub transaction_begin_keywords: &'static [&'static str],
    /// Whether `ALTER TABLE ... ALTER COLUMN <col> <type>` omits the `TYPE` keyword.
    pub supports_bare_column_type_alter: bool,
    /// Whether `ALTER TABLE` accepts `MODIFY [COLUMN]` and `CHANGE [COLUMN]` clauses.
    pub supports_modify_change_column: bool,
    /// Optional trailing clause keywords accepted by the FK rewrite recognizer (e.g. `&["NOT", "VALID"]`).
    pub fk_trailing_keywords: &'static [&'static str],
    /// Whether online index creation fixes must be withheld inside an explicit transaction block.
    pub forbids_online_index_in_transaction: bool,
    /// Single-engine statement lint rules run for each parsed statement before portable rules.
    pub statement_rules: &'static [StatementLintRule],
    /// Single-engine `ALTER TABLE` clause rules run on large tables for each top-level clause.
    pub alter_table_clause_rules: &'static [AlterClauseLintRule],
    /// Single-engine `ALTER TABLE` post-clause rules run after all clauses of an `ALTER TABLE` statement.
    pub alter_table_post_rules: &'static [AlterTablePostRule],
}

impl SqlLintContribution {
    pub const EMPTY: Self = Self {
        auto_generated_column_keywords: &[],
        volatile_default_functions: &[],
        type_aliases: &[],
        type_spec_aliases: &[],
        non_column_add_keywords: &[],
        alter_add_index_modifiers: &[],
        alter_add_index_keywords: &[],
        column_type_terminators: &[],
        transaction_begin_keywords: &[],
        supports_bare_column_type_alter: false,
        supports_modify_change_column: false,
        fk_trailing_keywords: &[],
        forbids_online_index_in_transaction: false,
        statement_rules: &[],
        alter_table_clause_rules: &[],
        alter_table_post_rules: &[],
    };
}

/// Borrowed statement context passed to both portable and engine-contributed lint rules.
pub struct LintStatementContext<'a> {
    pub check_id: &'a CheckId,
    pub catalog: &'a SqlLintCatalog<'a>,
    pub profile: &'a Profile,
    pub contribution: &'a SqlLintContribution,
    pub workload: &'a dyn SqlLintWorkload,
    pub statements: &'a [String],
    pub script_tokens: &'a [Option<ScriptTokens>],
    pub script_state: &'a OnceCell<Box<dyn Any>>,
    pub in_transaction: bool,
    pub stmt: &'a str,
    pub tokens: &'a [String],
    pub upper: &'a [String],
    pub confirmed: Option<ConfirmedStatement<'a>>,
    pub statement_first: usize,
}

/// Borrowed `ALTER TABLE` context passed to engine-contributed alter-table rules.
pub struct AlterTableRuleContext<'a> {
    pub statement: &'a LintStatementContext<'a>,
    pub table: &'a LintTable<'a>,
    pub table_token: &'a str,
    pub before_count: usize,
}

/// Why a DDL lint rule skipped emitting a finding or refused input rather than panicking or truncating an untrusted name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqlLintLimitation {
    /// The input script exceeded [`MAX_LINT_SQL_BYTES`] before any lexing ran.
    InputTooLarge { bytes: usize, max_bytes: usize },
    /// The input script exceeded [`MAX_LINT_STATEMENTS`].
    TooManyStatements { max_statements: usize },
    /// A single statement exceeded [`MAX_LINT_SQL_BYTES`] before tokenization.
    StatementTooLarge { bytes: usize, max_bytes: usize },
    /// A single statement exceeded [`MAX_LINT_TOKENS_PER_STATEMENT`].
    TooManyTokens { max_tokens: usize },
    /// A statement contained an identifier the selected grammar could not resolve.
    OpaqueIdentifier,
    /// A workload query exceeded [`MAX_LINT_SQL_BYTES`] during active-reference checking.
    WorkloadQueryTooLarge { bytes: usize, max_bytes: usize },
    /// An identifier from the untrusted SQL statement was empty or whitespace-only after unquoting.
    EmptySubject { rule: &'static str },
    /// An identifier from the untrusted SQL statement contained a control character.
    ControlCharacterSubject { rule: &'static str },
    /// The formatted finding subject key exceeded [`MAX_SUBJECT_KEY_BYTES`].
    OversizedSubject { rule: &'static str, bytes: usize, max_bytes: usize },
    /// The formatted finding ID was rejected by the wire ID contract.
    InvalidSubject { rule: &'static str },
}

impl fmt::Display for SqlLintLimitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InputTooLarge { bytes, max_bytes } => {
                write!(f, "SQL script size ({bytes} bytes) exceeds the {max_bytes}-byte lint limit")
            }
            Self::TooManyStatements { max_statements } => {
                write!(f, "SQL script exceeds the {max_statements}-statement lint limit")
            }
            Self::StatementTooLarge { bytes, max_bytes } => {
                write!(f, "SQL statement size ({bytes} bytes) exceeds the {max_bytes}-byte lint limit")
            }
            Self::TooManyTokens { max_tokens } => {
                write!(f, "SQL statement exceeds the {max_tokens}-token lint limit")
            }
            Self::OpaqueIdentifier => f.write_str(&t!("view.sql_lint.opaque_identifier")),
            Self::WorkloadQueryTooLarge { bytes, max_bytes } => {
                write!(f, "Workload query size ({bytes} bytes) exceeds the {max_bytes}-byte lint limit")
            }
            Self::EmptySubject { rule } => {
                write!(f, "SQL lint rule `{rule}` encountered an empty identifier subject")
            }
            Self::ControlCharacterSubject { rule } => {
                write!(f, "SQL lint rule `{rule}` encountered a control character in an identifier subject")
            }
            Self::OversizedSubject { rule, bytes, max_bytes } => {
                write!(f, "SQL lint rule `{rule}` subject key ({bytes} bytes) exceeds the {max_bytes}-byte limit")
            }
            Self::InvalidSubject { rule } => {
                write!(f, "SQL lint rule `{rule}` encountered an invalid identifier subject")
            }
        }
    }
}

/// Admitted DDL lint findings paired with typed limitations for any skipped findings.
#[derive(Clone, Debug, Default)]
pub struct SqlLintOutcome {
    pub findings: Vec<Finding>,
    pub limitations: Vec<SqlLintLimitation>,
}

pub enum LintSubject<'a> {
    Single(&'a str),
    Qualified(&'a str, &'a str),
    Named(&'a str, &'a str),
}

impl LintSubject<'_> {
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

pub fn lint_finding(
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

pub fn lint_sql_with(
    check_id: &CheckId,
    catalog: &SqlLintCatalog<'_>,
    sql: &str,
    profile: &Profile,
    contribution: &SqlLintContribution,
    workload: &dyn SqlLintWorkload,
) -> Vec<Finding> {
    lint_sql_outcome_with(check_id, catalog, sql, profile, contribution, workload).findings
}

pub fn lint_sql_outcome_with(
    check_id: &CheckId,
    catalog: &SqlLintCatalog<'_>,
    sql: &str,
    profile: &Profile,
    contribution: &SqlLintContribution,
    workload: &dyn SqlLintWorkload,
) -> SqlLintOutcome {
    match try_lint_sql_with(check_id, catalog, sql, profile, contribution, workload) {
        Ok(outcome) => outcome,
        Err(SqlLintRefusal::InputTooLarge { bytes, max_bytes }) => SqlLintOutcome {
            findings: Vec::new(),
            limitations: vec![SqlLintLimitation::InputTooLarge { bytes, max_bytes }],
        },
        Err(SqlLintRefusal::TooManyStatements { max_statements }) => SqlLintOutcome {
            findings: Vec::new(),
            limitations: vec![SqlLintLimitation::TooManyStatements { max_statements }],
        },
    }
}

fn tokenize_script(
    statements: &[String],
    grammar: &GrammarProfile,
    limitations: &mut Vec<SqlLintLimitation>,
) -> Vec<Option<ScriptTokens>> {
    statements
        .iter()
        .map(|stmt| match try_tokenize(stmt, grammar) {
            Ok(tokens) => {
                let upper = tokens.iter().map(|t| t.to_ascii_uppercase()).collect();
                Some(ScriptTokens { tokens, upper })
            }
            Err(error) => {
                limitations.push(match error {
                    TokenizeError::InputTooLarge { bytes, max_bytes } => {
                        SqlLintLimitation::StatementTooLarge { bytes, max_bytes }
                    }
                    TokenizeError::TooManyTokens { max_tokens } => SqlLintLimitation::TooManyTokens { max_tokens },
                    TokenizeError::OpaqueIdentifier => SqlLintLimitation::OpaqueIdentifier,
                });
                None
            }
        })
        .collect()
}

pub fn try_lint_sql_with(
    check_id: &CheckId,
    catalog: &SqlLintCatalog<'_>,
    sql: &str,
    profile: &Profile,
    contribution: &SqlLintContribution,
    workload: &dyn SqlLintWorkload,
) -> std::result::Result<SqlLintOutcome, SqlLintRefusal> {
    if sql.len() > MAX_LINT_SQL_BYTES {
        return Err(SqlLintRefusal::InputTooLarge { bytes: sql.len(), max_bytes: MAX_LINT_SQL_BYTES });
    }
    let grammar = profile.grammar();
    let spans = try_split_statement_spans(sql, grammar)?;
    let confirmed_spans = try_confirmed_statement_spans(sql, grammar)?;
    let statements: Vec<String> = spans.iter().map(|span| span.statement.clone()).collect();
    let mut outcome = SqlLintOutcome::default();
    let script_tokens = tokenize_script(&statements, grammar, &mut outcome.limitations);
    let fully_tokenized = script_tokens.iter().all(Option::is_some);
    let script_state = OnceCell::new();
    let created_indexes = collect_script_indexes(&script_tokens, grammar, contribution);
    let mut in_transaction = false;
    let (mut previous, mut utf16, mut line) = (0, 0, 1);
    for (idx, span) in spans.iter().enumerate() {
        let prefix = &sql[previous..span.start];
        utf16 += prefix.encode_utf16().count();
        line += prefix.bytes().filter(|byte| *byte == b'\n').count();
        previous = span.start;
        let source = &sql[span.start..span.end];
        let evidence =
            StatementEvidence { sql: source.into(), start: utf16, end: utf16 + source.encode_utf16().count(), line };
        let first = outcome.findings.len();
        let confirmed = if fully_tokenized && outcome.limitations.is_empty() {
            ConfirmedStatement::read(sql, span, &confirmed_spans)
        } else {
            None
        };
        if let Some(parsed) = script_tokens[idx].as_ref() {
            lint_single_statement(
                check_id,
                catalog,
                &span.statement,
                parsed,
                confirmed,
                profile,
                contribution,
                workload,
                &statements,
                &script_tokens,
                &script_state,
                &created_indexes,
                &mut in_transaction,
                &mut outcome,
            );
        }
        for finding in &mut outcome.findings[first..] {
            finding.facts.statement = Some(evidence.clone());
        }
    }
    if !fully_tokenized || !outcome.limitations.is_empty() {
        for finding in &mut outcome.findings {
            if let Some(fix) = finding.fix.as_mut() {
                fix.sql = None;
            }
        }
    }
    Ok(outcome)
}

pub fn apply_sql_fixes_with(
    check_id: &CheckId,
    catalog: &SqlLintCatalog<'_>,
    sql: &str,
    profile: &Profile,
    contribution: &SqlLintContribution,
    workload: &dyn SqlLintWorkload,
) -> (String, usize) {
    try_apply_sql_fixes_with(check_id, catalog, sql, profile, contribution, workload)
        .unwrap_or_else(|_| (sql.to_string(), 0))
}

/// Only an edit derived from this user statement may be spliced into the document.
fn user_edit(fix: &culprit_model::Fix) -> Option<&str> {
    match fix.sql.as_ref()? {
        culprit_model::SuggestedSql::Statement {
            source: culprit_model::StatementSqlSource::User,
            text,
            follow_up: None,
        } => Some(text),
        _ => None,
    }
}

pub fn try_apply_sql_fixes_with(
    check_id: &CheckId,
    catalog: &SqlLintCatalog<'_>,
    sql: &str,
    profile: &Profile,
    contribution: &SqlLintContribution,
    workload: &dyn SqlLintWorkload,
) -> std::result::Result<(String, usize), SqlLintRefusal> {
    if sql.len() > MAX_LINT_SQL_BYTES {
        return Err(SqlLintRefusal::InputTooLarge { bytes: sql.len(), max_bytes: MAX_LINT_SQL_BYTES });
    }
    let grammar = profile.grammar();
    let spans = try_split_statement_spans(sql, grammar)?;
    if spans.is_empty() {
        return Ok((sql.to_string(), 0));
    }
    let statements: Vec<String> = spans.iter().map(|span| span.statement.clone()).collect();
    let mut limitations = Vec::new();
    let script_tokens = tokenize_script(&statements, grammar, &mut limitations);
    if !limitations.is_empty() || script_tokens.iter().any(Option::is_none) {
        return Ok((sql.to_string(), 0));
    }
    let script_state = OnceCell::new();
    let mut created_indexes = collect_script_indexes(&script_tokens, grammar, contribution);
    let confirmed_spans = try_confirmed_statement_spans(sql, grammar)?;
    let mut out = String::with_capacity(sql.len() + 128);
    let mut last_pos = 0usize;
    let mut applied = 0usize;
    let mut in_transaction = false;

    for (idx, span) in spans.iter().enumerate() {
        let mut stmt_outcome = SqlLintOutcome::default();
        let confirmed = ConfirmedStatement::read(sql, span, &confirmed_spans);
        if let Some(parsed) = script_tokens[idx].as_ref() {
            lint_single_statement(
                check_id,
                catalog,
                &span.statement,
                parsed,
                confirmed,
                profile,
                contribution,
                workload,
                &statements,
                &script_tokens,
                &script_state,
                &created_indexes,
                &mut in_transaction,
                &mut stmt_outcome,
            );
        }
        if !stmt_outcome.limitations.is_empty() {
            return Ok((sql.to_string(), 0));
        }
        let stmt_findings = stmt_outcome.findings;

        out.push_str(&sql[last_pos..span.start]);

        let mut emitted_fk_fixes = Vec::<String>::new();
        for f in &stmt_findings {
            if f.facts.cause == Some(FindingCause::ForeignKeyIndex)
                && !(in_transaction && contribution.forbids_online_index_in_transaction)
                && let Some(fix_sql) = f.fix.as_ref().and_then(user_edit)
            {
                let trimmed = fix_sql.trim();
                if !emitted_fk_fixes.iter().any(|prev| prev == trimmed) {
                    let Ok(fix_spans) = try_split_statement_spans(trimmed, grammar) else {
                        return Ok((sql.to_string(), 0));
                    };
                    if fix_spans.is_empty() {
                        return Ok((sql.to_string(), 0));
                    }
                    for fix_span in fix_spans {
                        let Ok(tokens) = try_tokenize(&fix_span.statement, grammar) else {
                            return Ok((sql.to_string(), 0));
                        };
                        let upper: Vec<String> = tokens.iter().map(|t| t.to_ascii_uppercase()).collect();
                        collect_statement_indexes(&tokens, &upper, grammar, contribution, &mut created_indexes);
                    }
                    out.push_str(trimmed);
                    out.push('\n');
                    emitted_fk_fixes.push(trimmed.to_string());
                    applied += 1;
                }
            }
        }

        let replacements: Vec<&str> = stmt_findings
            .iter()
            .filter(|f| f.facts.cause != Some(FindingCause::ForeignKeyIndex))
            .filter_map(|f| f.fix.as_ref().and_then(user_edit))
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

#[allow(clippy::too_many_arguments)]
fn lint_single_statement(
    check_id: &CheckId,
    catalog: &SqlLintCatalog<'_>,
    stmt: &str,
    parsed: &ScriptTokens,
    confirmed: Option<ConfirmedStatement<'_>>,
    profile: &Profile,
    contribution: &SqlLintContribution,
    workload: &dyn SqlLintWorkload,
    statements: &[String],
    script_tokens: &[Option<ScriptTokens>],
    script_state: &OnceCell<Box<dyn Any>>,
    created_indexes: &[(String, Vec<String>)],
    in_transaction: &mut bool,
    outcome: &mut SqlLintOutcome,
) {
    let tokens = &parsed.tokens;
    let upper = &parsed.upper;
    if tokens.is_empty() {
        return;
    }
    if is_transaction_begin(upper, contribution) {
        *in_transaction = true;
        return;
    }
    if is_transaction_end(upper) {
        *in_transaction = false;
        return;
    }
    let ctx = LintStatementContext {
        check_id,
        catalog,
        profile,
        contribution,
        workload,
        statements,
        script_tokens,
        script_state,
        in_transaction: *in_transaction,
        stmt,
        tokens,
        upper,
        confirmed,
        statement_first: outcome.findings.len(),
    };
    for rule in contribution.statement_rules {
        rule(&ctx, outcome);
    }
    check_drop_or_truncate(&ctx, outcome);
    check_alter_table(&ctx, created_indexes, outcome);
}

fn is_transaction_begin(upper: &[String], contribution: &SqlLintContribution) -> bool {
    (upper.first().map(String::as_str) == Some("BEGIN")
        && match upper.get(1).map(String::as_str) {
            None | Some("WORK" | "TRANSACTION" | "ISOLATION" | "READ" | "NOT") => true,
            Some(word) => contribution.transaction_begin_keywords.iter().any(|kw| kw.eq_ignore_ascii_case(word)),
        })
        || (upper.first().map(String::as_str) == Some("START")
            && upper.get(1).map(String::as_str) == Some("TRANSACTION"))
}

fn is_transaction_end(upper: &[String]) -> bool {
    matches!(upper.first().map(String::as_str), Some("COMMIT" | "ROLLBACK" | "END"))
}

pub fn find_table<'a>(
    catalog: &'a SqlLintCatalog<'a>,
    raw: &str,
    grammar: &GrammarProfile,
) -> Option<&'a LintTable<'a>> {
    catalog.tables.iter().find(|t| table_matches(t, raw, grammar))
}

pub fn table_matches(table: &LintTable<'_>, raw: &str, grammar: &GrammarProfile) -> bool {
    if let Some(parts) = identifier_parts_for_grammar(raw, grammar) {
        return match parts.as_slice() {
            [.., schema, name] => table.schema.eq_ignore_ascii_case(schema) && table.name.eq_ignore_ascii_case(name),
            [name] => table.name.eq_ignore_ascii_case(name),
            [] => false,
        };
    }
    let cleaned = unquote_ident_for_grammar(raw, grammar);
    if let Some((schema, name)) = cleaned.rsplit_once('.') {
        table.schema.eq_ignore_ascii_case(schema) && table.name.eq_ignore_ascii_case(name)
    } else {
        table.name.eq_ignore_ascii_case(&cleaned)
    }
}

pub fn is_large_table(t: &LintTable<'_>) -> bool {
    table_rows(t) >= LARGE_TABLE_ROWS || table_bytes(t) >= LARGE_TABLE_BYTES
}

pub fn table_rows(t: &LintTable<'_>) -> f64 {
    t.rows.or(t.planner_rows).unwrap_or(0.0)
}

pub fn table_bytes(t: &LintTable<'_>) -> f64 {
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

pub fn push_table_metrics(f: &mut Finding, rows: f64, bytes: f64) {
    if rows > 0.0 {
        f.metrics.push(Metric::said(key!("view.sql_lint.metric.rows"), rows, Unit::Rows));
    }
    if bytes > 0.0 {
        f.metrics.push(Metric::said(key!("view.sql_lint.metric.size"), bytes, Unit::Bytes));
    }
}

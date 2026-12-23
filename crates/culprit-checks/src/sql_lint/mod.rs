//! Offline migration and DDL SQL linter against an admitted catalog, workload, and engine contributions.
//!
//! Portable rules cover cross-engine DDL risks (`DROP TABLE`/`DROP COLUMN`/`RENAME` workload breaks, `TRUNCATE` on
//! large tables, `ADD COLUMN ... NOT NULL` without default, volatile defaults, unindexed foreign keys, foreign-key
//! column type mismatches, and table-rewriting type changes). Single-engine DDL rules, syntax variants, and wording
//! are supplied by the admitted engine through [`SqlLintContribution`].

mod alter_table;
mod index_ddl;
#[cfg(test)]
mod tests;
pub mod workload;

use std::any::Any;
use std::cell::OnceCell;

use culprit_check_kit::sql_lint::{
    ConfirmedStatement, LintScript, LintStatementContext, ScriptTokens, SqlLintCatalog, SqlLintContribution,
    SqlLintLimitation, SqlLintOutcome, SqlLintRefusal, SqlLintWorkload, TokenizeError, try_split_statement_spans,
    try_tokenize,
};
use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{Finding, FindingCause, StatementEvidence};
use culprit_model::{CheckId, Profile};

use alter_table::check_alter_table;
pub use alter_table::{normalized_base_type, normalized_base_type_with};
use index_ddl::{check_drop_or_truncate, collect_script_indexes, collect_statement_indexes};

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
    let workload = workload::SearchedOnce::new(workload);
    let lint = || lint_script(check_id, catalog, sql, profile, contribution, &workload);
    let mut outcome = lint()?;
    let (recorded, recording) = culprit_model::i18n::record(lint);
    for (finding, recorded) in outcome.findings.iter_mut().zip(&recorded?.findings) {
        culprit_check_kit::recipes::keep_recipes(finding, recorded, &recording);
    }
    Ok(outcome)
}

fn lint_script(
    check_id: &CheckId,
    catalog: &SqlLintCatalog<'_>,
    sql: &str,
    profile: &Profile,
    contribution: &SqlLintContribution,
    workload: &dyn SqlLintWorkload,
) -> std::result::Result<SqlLintOutcome, SqlLintRefusal> {
    let grammar = profile.grammar();
    let script = LintScript::parse(sql, grammar)?;
    let spans = script.spans();
    let confirmations = script.confirmations()?;
    let statements: Vec<String> = spans.iter().map(|span| span.statement.clone()).collect();
    let mut outcome = SqlLintOutcome::default();
    let script_tokens = tokenize_script(&statements, grammar, &mut outcome.limitations);
    let fully_tokenized = script_tokens.iter().all(Option::is_some);
    let script_state = OnceCell::new();
    let created_indexes = collect_script_indexes(&script_tokens, grammar, contribution);
    let mut in_transaction = false;
    let (mut previous, mut utf16, mut line) = (0, 0, 1);
    for (idx, (span, confirmed)) in spans.iter().zip(confirmations).enumerate() {
        let prefix = &sql[previous..span.start];
        utf16 += prefix.encode_utf16().count();
        line += prefix.bytes().filter(|byte| *byte == b'\n').count();
        previous = span.start;
        let source = &sql[span.start..span.end];
        let evidence =
            StatementEvidence { sql: source.into(), start: utf16, end: utf16 + source.encode_utf16().count(), line };
        let first = outcome.findings.len();
        let confirmed = if fully_tokenized && outcome.limitations.is_empty() { confirmed } else { None };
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
    let grammar = profile.grammar();
    let script = LintScript::parse(sql, grammar)?;
    let spans = script.spans();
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
    let confirmations = script.confirmations()?;
    let mut out = String::with_capacity(sql.len() + 128);
    let mut last_pos = 0usize;
    let mut applied = 0usize;
    let mut in_transaction = false;

    for (idx, (span, confirmed)) in spans.iter().zip(confirmations).enumerate() {
        let mut stmt_outcome = SqlLintOutcome::default();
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
    let prefix = format!("{}:", check_id.as_str());
    for finding in &mut outcome.findings[ctx.statement_first..] {
        if finding.facts.rule_id.is_none()
            && let Some(rest) = finding.id.as_str().strip_prefix(&prefix)
            && let Some((kind, _)) = rest.split_once(':')
        {
            finding.facts.rule_id = Some(format!("{prefix}{kind}"));
        }
    }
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

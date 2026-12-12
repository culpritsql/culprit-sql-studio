//! Portable `ALTER TABLE` foreign-key, workload-break, required-column, volatile-default, and type-rewrite checks.

use culprit_check_kit::index_findings::{create_statement_index_sql_in, subject};
use culprit_check_kit::severity_score as base_score;
use culprit_model::dialect::strip_direction;
use culprit_model::finding::{Actionability, Category, Confidence, FindingCause, SubjectKind};
use culprit_model::{Fix, Profile, Severity, t};

use super::index_ddl::check_workload_references;
use super::lex::{compact_sql, parse_paren_list, split_top_level_commas, unquote_ident_for_grammar};
use super::rewrite::{AlterForeignKeyRewrite, AlterTableRewrite};
use super::target::established_table;
use super::{
    AlterTableRuleContext, GB, HIGH_TABLE_ROWS, LintStatementContext, LintSubject, LintTable, SqlLintContribution,
    SqlLintOutcome, find_table, is_large_table, lint_finding, push_table_metrics, table_bytes, table_matches,
    table_rows, table_size_label,
};

pub(super) fn check_alter_table(
    ctx: &LintStatementContext<'_>,
    created_indexes: &[(String, Vec<String>)],
    outcome: &mut SqlLintOutcome,
) {
    if ctx.upper.first().map(String::as_str) != Some("ALTER") || ctx.upper.get(1).map(String::as_str) != Some("TABLE") {
        return;
    }
    let mut pos = 2;
    if ctx.upper.get(pos).map(String::as_str) == Some("IF")
        && ctx.upper.get(pos + 1).map(String::as_str) == Some("EXISTS")
    {
        pos += 2;
    }
    if ctx.upper.get(pos).map(String::as_str) == Some("ONLY") {
        pos += 1;
    }
    let grammar = ctx.profile.grammar();
    let Some(table_token) = ctx.tokens.get(pos) else { return };
    let Some(table) = find_table(ctx.catalog, table_token, grammar) else {
        return;
    };
    if pos + 1 >= ctx.tokens.len() {
        return;
    }

    let rewrite = AlterTableRewrite::read(ctx.profile, ctx.contribution, ctx.confirmed);
    let before_count = outcome.findings.len();
    let scope = AlterTableScope {
        ctx,
        created_indexes,
        table,
        table_token: rewrite.alter_target.map_or("<table>", |name| name.text),
        fk_rewrite: rewrite.fk.as_ref(),
        before_count,
    };
    let rule_ctx = AlterTableRuleContext { statement: ctx, table, table_token: scope.table_token, before_count };

    for (clause_tokens, clause_upper) in split_top_level_commas(&ctx.tokens[pos + 1..], &ctx.upper[pos + 1..]) {
        check_alter_table_action(&scope, &rule_ctx, clause_tokens, clause_upper, outcome);
    }

    for rule in ctx.contribution.alter_table_post_rules {
        rule(&rule_ctx, outcome);
    }
}

struct AlterTableScope<'a> {
    ctx: &'a LintStatementContext<'a>,
    created_indexes: &'a [(String, Vec<String>)],
    table: &'a LintTable<'a>,
    table_token: &'a str,
    fk_rewrite: Option<&'a AlterForeignKeyRewrite<'a>>,
    before_count: usize,
}

fn check_alter_table_action(
    scope: &AlterTableScope<'_>,
    rule_ctx: &AlterTableRuleContext<'_>,
    tokens: &[String],
    upper: &[String],
    outcome: &mut SqlLintOutcome,
) {
    check_foreign_key_clause(scope, tokens, upper, outcome);
    check_drop_or_rename_column(scope, tokens, upper, outcome);
    check_add_not_null_without_default(scope, tokens, upper, outcome);

    if !is_large_table(scope.table) {
        return;
    }

    check_add_volatile_default(scope, tokens, upper, outcome);
    let had_rewrite = check_column_type_rewrite(scope, tokens, upper, outcome);

    for rule in scope.ctx.contribution.alter_table_clause_rules {
        rule(rule_ctx, tokens, upper, had_rewrite, outcome);
    }
}

fn check_foreign_key_clause(
    scope: &AlterTableScope<'_>,
    tokens: &[String],
    upper: &[String],
    outcome: &mut SqlLintOutcome,
) {
    let grammar = scope.ctx.profile.grammar();
    if let Some(fk_pos) = upper.windows(2).position(|w| w == ["FOREIGN", "KEY"])
        && let Some((child_cols, rest_idx)) = parse_paren_list(tokens, fk_pos + 2, grammar)
        && let Some(ref_offset) = upper[rest_idx..].iter().position(|t| t == "REFERENCES")
    {
        let ref_pos = rest_idx + ref_offset;
        if let Some(raw_parent) = tokens.get(ref_pos + 1) {
            let parent_cols = parse_paren_list(tokens, ref_pos + 2, grammar).map(|(cols, _)| cols).unwrap_or_default();
            check_foreign_key_addition(scope, &child_cols, raw_parent, &parent_cols, outcome);
        }
    }
}

fn check_drop_or_rename_column(
    scope: &AlterTableScope<'_>,
    tokens: &[String],
    upper: &[String],
    outcome: &mut SqlLintOutcome,
) {
    let grammar = scope.ctx.profile.grammar();
    if upper.first().map(String::as_str) == Some("DROP") {
        let second = upper.get(1).map(String::as_str).unwrap_or("");
        if !matches!(second, "CONSTRAINT" | "FOREIGN" | "CHECK" | "PRIMARY" | "UNIQUE" | "INDEX") {
            let mut col_idx = if second == "COLUMN" { 2 } else { 1 };
            if upper.get(col_idx).map(String::as_str) == Some("IF")
                && upper.get(col_idx + 1).map(String::as_str) == Some("EXISTS")
            {
                col_idx += 2;
            }
            if let Some(raw_col) = tokens.get(col_idx) {
                let col_name = unquote_ident_for_grammar(raw_col, grammar);
                check_workload_references(scope.ctx, scope.table, Some(&col_name), "DROP COLUMN", outcome);
            }
        }
    } else if upper.first().map(String::as_str) == Some("RENAME") {
        let second = upper.get(1).map(String::as_str).unwrap_or("");
        if second == "COLUMN" {
            if let Some(raw_col) = tokens.get(2) {
                let col_name = unquote_ident_for_grammar(raw_col, grammar);
                check_workload_references(scope.ctx, scope.table, Some(&col_name), "RENAME COLUMN", outcome);
            }
        } else if second == "TO" {
            check_workload_references(scope.ctx, scope.table, None, "RENAME TABLE", outcome);
        } else if !matches!(second, "CONSTRAINT" | "INDEX" | "KEY" | "")
            && upper.get(2).map(String::as_str) == Some("TO")
            && let Some(raw_col) = tokens.get(1)
        {
            let col_name = unquote_ident_for_grammar(raw_col, grammar);
            check_workload_references(scope.ctx, scope.table, Some(&col_name), "RENAME COLUMN", outcome);
        }
    } else if scope.ctx.contribution.supports_modify_change_column
        && upper.first().map(String::as_str) == Some("CHANGE")
    {
        let col_idx = if upper.get(1).map(String::as_str) == Some("COLUMN") { 2 } else { 1 };
        if let (Some(raw_old), Some(raw_new)) = (tokens.get(col_idx), tokens.get(col_idx + 1)) {
            let old_col = unquote_ident_for_grammar(raw_old, grammar);
            let new_col = unquote_ident_for_grammar(raw_new, grammar);
            if !old_col.eq_ignore_ascii_case(&new_col) {
                check_workload_references(scope.ctx, scope.table, Some(&old_col), "RENAME COLUMN", outcome);
            }
        }
    }
}

fn check_add_not_null_without_default(
    scope: &AlterTableScope<'_>,
    tokens: &[String],
    upper: &[String],
    outcome: &mut SqlLintOutcome,
) {
    let table = scope.table;
    if upper.first().map(String::as_str) != Some("ADD") || table_rows(table) < 1.0 {
        return;
    }
    let second = upper.get(1).map(String::as_str).unwrap_or("");
    if matches!(second, "CONSTRAINT" | "FOREIGN" | "CHECK" | "PRIMARY" | "UNIQUE" | "INDEX")
        || scope.ctx.contribution.non_column_add_keywords.iter().any(|kw| kw.eq_ignore_ascii_case(second))
    {
        return;
    }
    let mut col_idx = if second == "COLUMN" { 2 } else { 1 };
    if upper.get(col_idx).map(String::as_str) == Some("IF")
        && upper.get(col_idx + 1).map(String::as_str) == Some("NOT")
        && upper.get(col_idx + 2).map(String::as_str) == Some("EXISTS")
    {
        col_idx += 3;
    }
    let Some(raw_col) = tokens.get(col_idx) else {
        return;
    };
    let rest = &upper[col_idx + 1..];
    let has_not_null = has_top_level_not_null(rest);
    let auto_keywords = scope.ctx.contribution.auto_generated_column_keywords;
    let has_default = rest.iter().any(|t| {
        let word = t.as_str();
        matches!(word, "DEFAULT" | "GENERATED" | "IDENTITY")
            || auto_keywords.iter().any(|kw| kw.eq_ignore_ascii_case(word))
    });
    if has_not_null && !has_default {
        let rows = table_rows(table);
        let bytes = table_bytes(table);
        let qual = table.qualified();
        let col_name = unquote_ident_for_grammar(raw_col, scope.ctx.profile.grammar());
        let Some(mut f) = lint_finding(
            scope.ctx.check_id,
            "not-null-without-default",
            LintSubject::Qualified(&qual, &col_name),
            Category::Maintenance,
            subject(SubjectKind::Table, &qual),
            &mut outcome.limitations,
        ) else {
            return;
        };
        f.facts.cause = Some(FindingCause::RequiredColumn);
        f.actionability = Actionability::NeedsAttention;
        f.confidence = Confidence::High;
        f.severity = Severity::High;
        f.impact.score = base_score(f.severity);
        let size = table_size_label(rows, bytes);
        f.impact.set_label(t!("view.sql_lint.not_null_without_default.impact"));
        f.title = t!(
            "view.sql_lint.not_null_without_default.title",
            column = format!("{}.{col_name}", table.name),
            size = &size
        );
        f.summary = t!(
            "view.sql_lint.not_null_without_default.summary",
            sql = compact_sql(scope.ctx.stmt),
            column = &col_name,
            table = &qual,
            size = size
        );
        f.fix = Some(Fix {
            summary: t!("view.sql_lint.not_null_without_default.fix", column = &col_name),
            sql: None,
            cost: None,
        });
        push_table_metrics(&mut f, rows, bytes);
        f.verify = vec![t!("view.sql_lint.not_null_without_default.verify")];
        outcome.findings.push(f);
    }
}

fn check_add_volatile_default(
    scope: &AlterTableScope<'_>,
    tokens: &[String],
    upper: &[String],
    outcome: &mut SqlLintOutcome,
) {
    if upper.first().map(String::as_str) != Some("ADD") {
        return;
    }
    let second = upper.get(1).map(String::as_str).unwrap_or("");
    if matches!(second, "CONSTRAINT" | "FOREIGN" | "CHECK" | "PRIMARY" | "UNIQUE" | "EXCLUDE") {
        return;
    }
    let mut col_idx = if second == "COLUMN" { 2 } else { 1 };
    if upper.get(col_idx).map(String::as_str) == Some("IF")
        && upper.get(col_idx + 1).map(String::as_str) == Some("NOT")
        && upper.get(col_idx + 2).map(String::as_str) == Some("EXISTS")
    {
        col_idx += 3;
    }
    let (Some(raw_col), Some(def_pos)) =
        (tokens.get(col_idx), upper[col_idx + 1..].iter().position(|t| t == "DEFAULT"))
    else {
        return;
    };
    let fn_idx = col_idx + 1 + def_pos + 1;
    let volatile_fns = scope.ctx.contribution.volatile_default_functions;
    if let Some(fn_tok) = upper.get(fn_idx)
        && tokens.get(fn_idx + 1).map(String::as_str) == Some("(")
        && is_volatile_default_function(fn_tok, volatile_fns)
    {
        let table = scope.table;
        let rows = table_rows(table);
        let bytes = table_bytes(table);
        let qual = table.qualified();
        let col_name = unquote_ident_for_grammar(raw_col, scope.ctx.profile.grammar());
        let fn_display = &tokens[fn_idx];
        let Some(mut f) = lint_finding(
            scope.ctx.check_id,
            "volatile-default",
            LintSubject::Qualified(&qual, &col_name),
            Category::Maintenance,
            subject(SubjectKind::Table, &qual),
            &mut outcome.limitations,
        ) else {
            return;
        };
        f.facts.cause = Some(FindingCause::VolatileDefault);
        f.actionability = Actionability::NeedsAttention;
        f.confidence = Confidence::High;
        f.severity = if rows >= HIGH_TABLE_ROWS || bytes >= GB { Severity::High } else { Severity::Medium };
        f.impact.score = base_score(f.severity);
        let size = table_size_label(rows, bytes);
        f.impact.set_label(size.clone());
        f.title = t!(
            "view.sql_lint.volatile_default.title",
            column = format!("{}.{col_name}", table.name),
            function = fn_display,
            size = &size
        );
        f.summary = t!(
            "view.sql_lint.volatile_default.summary",
            sql = compact_sql(scope.ctx.stmt),
            column = &col_name,
            table = &qual,
            size = size,
            function = fn_display
        );
        f.fix = Some(Fix {
            summary: t!(
                "view.sql_lint.volatile_default.fix",
                column = &col_name,
                set_default =
                    format!("ALTER TABLE {} ALTER COLUMN {raw_col} SET DEFAULT {fn_display}();", scope.table_token)
            ),
            sql: None,
            cost: None,
        });
        push_table_metrics(&mut f, rows, bytes);
        f.verify = vec![t!("view.sql_lint.verify.lock_timeout")];
        outcome.findings.push(f);
    }
}

fn has_top_level_not_null(upper: &[String]) -> bool {
    let mut depth = 0usize;
    for (i, tok) in upper.iter().enumerate() {
        match tok.as_str() {
            "(" => depth += 1,
            ")" => depth = depth.saturating_sub(1),
            "NOT"
                if depth == 0
                    && upper.get(i + 1).map(String::as_str) == Some("NULL")
                    && (i == 0 || upper[i - 1] != "IS") =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn check_column_type_rewrite(
    scope: &AlterTableScope<'_>,
    tokens: &[String],
    upper: &[String],
    outcome: &mut SqlLintOutcome,
) -> bool {
    let head = upper.first().map(String::as_str);
    let recognized_head = head == Some("ALTER")
        || (scope.ctx.contribution.supports_modify_change_column && matches!(head, Some("MODIFY" | "CHANGE")));
    if !recognized_head {
        return false;
    }
    let table = scope.table;
    let rows = table_rows(table);
    let bytes = table_bytes(table);
    let qual = table.qualified();
    let type_change = parse_column_type_change(tokens, upper, 0, scope.ctx.profile.grammar(), scope.ctx.contribution);
    let is_rewrite = type_change.is_some_and(|(col_name, new_type, has_using_or_collate)| {
        if has_using_or_collate {
            return true;
        }
        let existing = scope.ctx.catalog.columns.iter().find(|c| {
            c.schema.eq_ignore_ascii_case(table.schema)
                && c.table.eq_ignore_ascii_case(table.name)
                && c.name.eq_ignore_ascii_case(&col_name)
        });
        match existing {
            Some(col) => !is_metadata_only_type_change(
                scope.ctx.profile,
                &col.data_type,
                &new_type,
                scope.ctx.contribution.type_spec_aliases,
            ),
            None => true,
        }
    });
    if is_rewrite
        && !outcome.findings[scope.before_count..]
            .iter()
            .any(|f| f.facts.cause == Some(FindingCause::TableRewrite) && f.subject.name == qual)
    {
        if let Some(mut f) = lint_finding(
            scope.ctx.check_id,
            "table-rewrite",
            LintSubject::Single(&qual),
            Category::Maintenance,
            subject(SubjectKind::Table, &qual),
            &mut outcome.limitations,
        ) {
            f.facts.cause = Some(FindingCause::TableRewrite);
            f.actionability = Actionability::NeedsAttention;
            f.confidence = Confidence::High;
            f.severity = if rows >= HIGH_TABLE_ROWS || bytes >= GB { Severity::High } else { Severity::Medium };
            f.impact.score = base_score(f.severity);
            let size = table_size_label(rows, bytes);
            f.impact.set_label(size.clone());
            f.title = t!("view.sql_lint.table_rewrite.title", table = table.name, size = &size);
            f.summary = t!(
                "view.sql_lint.table_rewrite.summary",
                sql = compact_sql(scope.ctx.stmt),
                table = &qual,
                size = size,
                name = table.name
            );
            f.fix = Some(Fix { summary: t!("view.sql_lint.table_rewrite.fix"), sql: None, cost: None });
            push_table_metrics(&mut f, rows, bytes);
            f.verify = vec![t!("view.sql_lint.verify.lock_timeout")];
            outcome.findings.push(f);
        }
    }
    is_rewrite
}

fn is_volatile_default_function(upper_fn: &str, volatile_fns: &[&str]) -> bool {
    let bare = upper_fn.rsplit('.').next().unwrap_or(upper_fn);
    volatile_fns.iter().any(|candidate| candidate.eq_ignore_ascii_case(bare))
}

fn check_foreign_key_addition(
    scope: &AlterTableScope<'_>,
    child_cols: &[String],
    raw_parent: &str,
    parent_cols: &[String],
    outcome: &mut SqlLintOutcome,
) {
    let catalog = scope.ctx.catalog;
    let stmt = scope.ctx.stmt;
    let child_table = scope.table;
    let ctx = scope.ctx;
    let grammar = ctx.profile.grammar();
    let before_count = scope.before_count;
    if child_cols.is_empty() {
        return;
    }
    let child_qual = child_table.qualified();
    let covered_in_snapshot = catalog.indexes.iter().any(|ix| {
        ix.schema.eq_ignore_ascii_case(child_table.schema)
            && ix.table.eq_ignore_ascii_case(child_table.name)
            && !ix.is_disabled
            && index_covers_prefix(ix.columns, child_cols)
    });
    let covered_in_script = scope
        .created_indexes
        .iter()
        .any(|(tbl, cols)| table_matches(child_table, tbl, grammar) && index_covers_prefix(cols, child_cols));
    let cols_label = child_cols.join(", ");
    if !covered_in_snapshot
        && !covered_in_script
        && !outcome.findings[before_count..].iter().any(|f| {
            f.facts.cause == Some(FindingCause::ForeignKeyIndex)
                && f.subject.name == child_qual
                && f.facts.index_keys == child_cols
        })
    {
        let subject_cols = if child_cols.iter().any(|c| c.trim().is_empty()) { "" } else { cols_label.as_str() };
        if let Some(mut f) = lint_finding(
            ctx.check_id,
            "unindexed-fk",
            LintSubject::Qualified(&child_qual, subject_cols),
            Category::Indexes,
            subject(SubjectKind::Table, &child_qual),
            &mut outcome.limitations,
        ) {
            f.facts.cause = Some(FindingCause::ForeignKeyIndex);
            f.facts.index_keys = child_cols.to_vec();
            f.actionability = Actionability::NeedsAttention;
            f.confidence = Confidence::High;
            f.severity = if is_large_table(child_table) { Severity::High } else { Severity::Medium };
            f.impact.score = base_score(f.severity);
            f.impact.set_label(t!("view.sql_lint.unindexed_fk.impact"));
            f.title = t!("view.sql_lint.unindexed_fk.title", table = child_table.name, columns = &cols_label);
            f.summary = t!(
                "view.sql_lint.unindexed_fk.summary",
                sql = compact_sql(stmt),
                table = &child_qual,
                columns = &cols_label,
                parent = raw_parent,
                name = child_table.name
            );
            let spec = ctx.profile;
            let blocked_in_tx = ctx.in_transaction && ctx.contribution.forbids_online_index_in_transaction;
            f.fix = Some(Fix {
                summary: t!("view.sql_lint.unindexed_fk.fix", table = &child_qual, columns = &cols_label),
                sql: scope.fk_rewrite.filter(|_| !blocked_in_tx).and_then(|fk| {
                    if !established_table(grammar, catalog, fk.table, child_table)
                        || !fk
                            .keys
                            .iter()
                            .copied()
                            .map(|key| unquote_ident_for_grammar(key, grammar))
                            .eq(child_cols.iter().map(String::as_str))
                        || fk.keys.iter().any(|key| spec.is_reserved_identifier(key))
                    {
                        return None;
                    }
                    create_statement_index_sql_in(
                        catalog.server,
                        child_table.schema,
                        child_table.name,
                        child_table.kind,
                        fk.table.text,
                        child_cols,
                        &fk.keys,
                        spec,
                    )
                    .map(culprit_model::SuggestedSql::user_statement)
                }),
                cost: None,
            });
            f.verify = vec![t!("view.sql_lint.unindexed_fk.verify")];
            outcome.findings.push(f);
        }
    }

    if let Some(parent_table) = find_table(catalog, raw_parent, grammar) {
        let aliases = ctx.contribution.type_aliases;
        for (child_col, parent_col) in child_cols.iter().zip(parent_cols.iter()) {
            let c_info = catalog.columns.iter().find(|c| {
                c.schema.eq_ignore_ascii_case(child_table.schema)
                    && c.table.eq_ignore_ascii_case(child_table.name)
                    && c.name.eq_ignore_ascii_case(child_col)
            });
            let p_info = catalog.columns.iter().find(|c| {
                c.schema.eq_ignore_ascii_case(parent_table.schema)
                    && c.table.eq_ignore_ascii_case(parent_table.name)
                    && c.name.eq_ignore_ascii_case(parent_col)
            });
            if let (Some(c), Some(p)) = (c_info, p_info)
                && normalized_base_type_with(&c.data_type, aliases) != normalized_base_type_with(&p.data_type, aliases)
            {
                let Some(mut f) = lint_finding(
                    ctx.check_id,
                    "fk-type-mismatch",
                    LintSubject::Qualified(&child_qual, &c.name),
                    Category::Indexes,
                    subject(SubjectKind::Table, &child_qual),
                    &mut outcome.limitations,
                ) else {
                    continue;
                };
                f.actionability = Actionability::NeedsAttention;
                f.confidence = Confidence::High;
                f.severity = Severity::Medium;
                f.impact.score = base_score(f.severity);
                let (child, parent) =
                    (format!("{child_qual}.{}", c.name), format!("{}.{}", parent_table.qualified(), p.name));
                f.impact.set_label(t!(
                    "view.sql_lint.fk_type_mismatch.impact",
                    child_type = &c.data_type,
                    parent_type = &p.data_type
                ));
                f.title = t!(
                    "view.sql_lint.fk_type_mismatch.title",
                    child = format!("{}.{}", child_table.name, c.name),
                    child_type = &c.data_type,
                    parent = format!("{}.{}", parent_table.name, p.name),
                    parent_type = &p.data_type
                );
                f.summary = t!(
                    "view.sql_lint.fk_type_mismatch.summary",
                    sql = compact_sql(stmt),
                    parent = &parent,
                    parent_type = &p.data_type,
                    child = &child,
                    child_type = &c.data_type
                );
                f.fix = Some(Fix {
                    summary: t!(
                        "view.sql_lint.fk_type_mismatch.fix",
                        child = &child,
                        parent = &parent,
                        parent_type = &p.data_type
                    ),
                    sql: None,
                    cost: None,
                });
                f.verify = vec![t!("view.sql_lint.fk_type_mismatch.verify")];
                outcome.findings.push(f);
            }
        }
    }
}

fn index_covers_prefix(index_cols: &[String], fk_cols: &[String]) -> bool {
    if index_cols.len() < fk_cols.len() {
        return false;
    }
    let prefix = &index_cols[..fk_cols.len()];
    fk_cols.iter().all(|fk| {
        let fk_clean = strip_direction(fk);
        prefix.iter().any(|ic| strip_direction(ic).eq_ignore_ascii_case(fk_clean))
    })
}

pub fn normalized_base_type(ty: &str) -> String {
    normalized_base_type_with(ty, &[])
}

pub fn normalized_base_type_with(ty: &str, aliases: &[(&str, &str)]) -> String {
    let lower = ty.trim().to_ascii_lowercase();
    let is_unsigned = lower.split_whitespace().any(|w| w == "unsigned" || w.ends_with(")unsigned"));
    let base_raw = lower
        .split('(')
        .next()
        .unwrap_or(&lower)
        .split_whitespace()
        .filter(|w| *w != "unsigned" && *w != "signed")
        .collect::<Vec<_>>()
        .join(" ");
    let canonical = aliases
        .iter()
        .find_map(|(alias, target)| alias.eq_ignore_ascii_case(&base_raw).then_some(*target))
        .unwrap_or(match base_raw.as_str() {
            "int" => "integer",
            "character varying" => "varchar",
            other => other,
        });
    if is_unsigned { format!("{canonical} unsigned") } else { canonical.to_string() }
}

/// Parse an `ALTER [COLUMN] <col> [SET DATA] TYPE <new_type>`, or an engine-enabled `MODIFY`/`CHANGE` or bare
/// `ALTER COLUMN <col> <new_type>` clause into `(column_name, new_type_spec, has_using_or_collate)`.
fn parse_column_type_change(
    tokens: &[String],
    upper: &[String],
    idx: usize,
    grammar: &culprit_model::dialect::GrammarProfile,
    contribution: &SqlLintContribution,
) -> Option<(String, String, bool)> {
    let head = upper.get(idx)?.as_str();
    let mut pos = idx + 1;
    let had_column_kw = upper.get(pos).map(String::as_str) == Some("COLUMN");
    if had_column_kw {
        pos += 1;
    }
    let col_name = unquote_ident_for_grammar(tokens.get(pos)?, grammar);
    pos += 1;
    let type_start = if contribution.supports_modify_change_column && head == "MODIFY" {
        pos
    } else if contribution.supports_modify_change_column && head == "CHANGE" {
        pos + 1
    } else if let Some(type_offset) = upper[pos..].iter().position(|t| t == "TYPE") {
        let between = &upper[pos..pos + type_offset];
        if !between.is_empty() && between != ["SET", "DATA"] {
            return None;
        }
        pos + type_offset + 1
    } else if contribution.supports_bare_column_type_alter
        && head == "ALTER"
        && had_column_kw
        && let Some(next_kw) = upper.get(pos).map(String::as_str)
        && !matches!(next_kw, "SET" | "DROP" | "RESET" | "ADD" | "TYPE" | "RESTART")
    {
        pos
    } else {
        return None;
    };
    if type_start >= tokens.len() {
        return None;
    }
    let has_using_or_collate = upper[type_start..].iter().any(|t| matches!(t.as_str(), "USING" | "COLLATE"));
    let type_end = upper[type_start..]
        .iter()
        .position(|t| {
            matches!(t.as_str(), "USING" | "COLLATE" | "NULL" | "NOT" | "DEFAULT" | "GENERATED" | "IDENTITY")
                || contribution.column_type_terminators.iter().any(|kw| kw.eq_ignore_ascii_case(t))
        })
        .map_or(tokens.len(), |off| type_start + off);
    if type_start >= type_end {
        return None;
    }
    let mut new_type = String::new();
    for tok in &tokens[type_start..type_end] {
        if matches!(tok.as_str(), "(" | ")" | ",") {
            new_type.push_str(tok);
        } else {
            if !new_type.is_empty() && !new_type.ends_with(['(', ',']) {
                new_type.push(' ');
            }
            new_type.push_str(tok);
        }
    }
    Some((col_name, new_type, has_using_or_collate))
}

fn parse_type_spec(raw: &str, type_spec_aliases: &[(&str, &str)]) -> (String, Option<(u32, Option<u32>)>) {
    let lower = raw.trim().to_ascii_lowercase();
    let (base_part, params_part) = match lower.split_once('(') {
        Some((b, p)) => (b, p.split(')').next()),
        None => (lower.as_str(), None),
    };
    let base_collapsed = base_part.split_whitespace().collect::<Vec<_>>().join(" ");
    let base = type_spec_aliases
        .iter()
        .find_map(|(alias, target)| alias.eq_ignore_ascii_case(&base_collapsed).then_some(*target))
        .unwrap_or(match base_collapsed.as_str() {
            "character varying" | "varchar" => "varchar",
            "decimal" | "numeric" => "numeric",
            other => other,
        })
        .to_string();
    let params = params_part.and_then(|p| {
        let mut parts = p.split(',');
        let p1 = parts.next()?.trim().parse::<u32>().ok()?;
        let p2 = parts.next().and_then(|s| s.trim().parse::<u32>().ok());
        Some((p1, p2))
    });
    (base, params)
}

fn is_metadata_only_type_change(
    profile: &Profile,
    old_type: &str,
    new_type: &str,
    type_spec_aliases: &[(&str, &str)],
) -> bool {
    let (old_base, old_params) = parse_type_spec(old_type, type_spec_aliases);
    let (new_base, new_params) = parse_type_spec(new_type, type_spec_aliases);
    profile.metadata_only_type_widening(&old_base, old_params, &new_base, new_params)
}

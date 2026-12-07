//! MySQL and MariaDB DDL lint rules, syntax facts, and wording.

use culprit_check_kit::index_findings::subject;
use culprit_check_kit::severity_score as base_score;
use culprit_checks::sql_lint::{
    AlterTableRuleContext, GB, HIGH_TABLE_ROWS, LintStatementContext, LintSubject, RewriteCursor, SqlLintContribution,
    SqlLintOutcome, compact_sql, established_index, established_table, find_table, is_large_table, lint_finding,
    push_table_metrics, table_bytes, table_rows, table_size_label, unquote_ident_for_grammar,
};
use culprit_model::Severity;
use culprit_model::finding::{Actionability, Category, Confidence, FindingCause, SubjectKind};
use culprit_mysql_knowledge::sql_lint as mysql_ddl;

const ONLINE_DDL_RULE: &str = "mysql-online-ddl";

pub(crate) static CONTRIBUTION: SqlLintContribution = SqlLintContribution {
    auto_generated_column_keywords: &["AUTO_INCREMENT"],
    volatile_default_functions: &["UUID", "RAND"],
    type_aliases: &[],
    type_spec_aliases: &[],
    non_column_add_keywords: &["KEY", "FULLTEXT", "SPATIAL"],
    alter_add_index_modifiers: &["FULLTEXT", "SPATIAL"],
    alter_add_index_keywords: &["KEY"],
    column_type_terminators: &["COMMENT", "FIRST", "AFTER"],
    transaction_begin_keywords: &[],
    supports_bare_column_type_alter: false,
    supports_modify_change_column: true,
    fk_trailing_keywords: &[],
    forbids_online_index_in_transaction: false,
    statement_rules: &[check_create_index, check_drop_index],
    alter_table_clause_rules: &[],
    alter_table_post_rules: &[check_online_alter_table],
};

fn check_create_index(ctx: &LintStatementContext<'_>, outcome: &mut SqlLintOutcome) {
    if ctx.upper.first().map(String::as_str) != Some("CREATE") {
        return;
    }
    let Some(idx_pos) = ctx.upper.iter().position(|t| t == "INDEX") else {
        return;
    };
    if idx_pos > 3 {
        return;
    }
    let Some(on_pos) = ctx.upper.iter().position(|t| t == "ON") else {
        return;
    };
    let Some(raw_table) = ctx.tokens.get(on_pos + 1) else {
        return;
    };
    let grammar = ctx.profile.grammar();
    let Some(table) = find_table(ctx.catalog, raw_table, grammar) else {
        return;
    };
    if !is_large_table(table) || mysql_ddl::uses_online_ddl(ctx.upper) {
        return;
    }
    let rows = table_rows(table);
    let bytes = table_bytes(table);
    let fix_sql = ctx.confirmed.and_then(|confirmed| {
        let mut cursor = confirmed.cursor(ctx.profile);
        let verb = cursor.identifier()?;
        if !verb.text.eq_ignore_ascii_case("CREATE") {
            return None;
        }
        cursor.keyword("UNIQUE");
        cursor.keyword("INDEX").then_some(())?;
        cursor.identifier_name()?;
        cursor.keyword("ON").then_some(())?;
        let name = cursor.name()?;
        cursor.keys(true)?;
        let end = cursor.pos();
        let edit = confirmed.accept_in_place(verb.start, end, &mut cursor)?;
        established_table(grammar, ctx.catalog, name, table).then(|| edit.append(mysql_ddl::CREATE_OPTIONS))
    });
    let qual = table.qualified();
    let size = table_size_label(rows, bytes);
    let words = mysql_ddl::create_index_words(table.name, &qual, &size, &compact_sql(ctx.stmt), fix_sql);
    let Some(mut f) = lint_finding(
        ctx.check_id,
        "blocking-index",
        LintSubject::Single(&qual),
        Category::Indexes,
        subject(SubjectKind::Table, &qual),
        &mut outcome.limitations,
    ) else {
        return;
    };
    f.actionability = Actionability::NeedsAttention;
    f.confidence = Confidence::High;
    f.severity = if rows >= HIGH_TABLE_ROWS || bytes >= GB { Severity::High } else { Severity::Medium };
    f.impact.score = base_score(f.severity);
    f.impact.set_label(words.impact_label);
    f.title = words.title;
    f.summary = words.summary;
    f.fix = words.fix;
    f.verify = words.verify;
    push_table_metrics(&mut f, rows, bytes);
    outcome.findings.push(f);
}

fn check_drop_index(ctx: &LintStatementContext<'_>, outcome: &mut SqlLintOutcome) {
    if ctx.upper.first().map(String::as_str) != Some("DROP") || ctx.upper.get(1).map(String::as_str) != Some("INDEX") {
        return;
    }
    let mut pos = 2;
    if ctx.upper.get(pos).map(String::as_str) == Some("IF")
        && ctx.upper.get(pos + 1).map(String::as_str) == Some("EXISTS")
    {
        pos += 2;
    }
    let Some(raw_idx) = ctx.tokens.get(pos) else { return };
    let grammar = ctx.profile.grammar();
    let idx_clean = unquote_ident_for_grammar(raw_idx, grammar);
    let idx_leaf = idx_clean.rsplit('.').next().unwrap_or(&idx_clean);
    let on_pos = ctx.upper.iter().position(|t| t == "ON").map(|pos| pos + 1);
    let on_table =
        on_pos.and_then(|pos| ctx.tokens.get(pos)).and_then(|raw_tbl| find_table(ctx.catalog, raw_tbl, grammar));
    let Some(ix) = ctx.catalog.indexes.iter().find(|i| {
        i.name.eq_ignore_ascii_case(idx_leaf)
            && on_table.is_none_or(|t| i.schema.eq_ignore_ascii_case(t.schema) && i.table.eq_ignore_ascii_case(t.name))
    }) else {
        return;
    };
    let Some(table) = ctx.catalog.table(ix.schema, ix.table).filter(|t| is_large_table(t)) else {
        return;
    };
    if mysql_ddl::uses_online_ddl(ctx.upper) {
        return;
    }
    let rows = table_rows(table);
    let bytes = table_bytes(table);
    let qual = table.qualified();
    let Some(mut f) = lint_finding(
        ctx.check_id,
        "blocking-drop-index",
        LintSubject::Single(ix.name),
        Category::Indexes,
        subject(SubjectKind::Index, format!("{qual}.{}", ix.name)),
        &mut outcome.limitations,
    ) else {
        return;
    };
    let edit = ctx.confirmed.and_then(|confirmed| {
        let mut cursor = confirmed.cursor(ctx.profile);
        let verb = cursor.identifier()?;
        if !verb.text.eq_ignore_ascii_case("DROP") {
            return None;
        }
        let leading_comments = cursor.comments();
        cursor.keyword("INDEX").then_some(())?;
        let token = cursor.identifier_name()?.text;
        cursor.keyword("ON").then_some(())?;
        let name = cursor.name()?;
        let index = culprit_checks::sql_lint::SourceName { text: token, schema: None, leaf: token };
        let end = cursor.pos();
        let accepted = confirmed.accept_restructure(verb.start, end, leading_comments, &mut cursor)?;
        if !established_table(grammar, ctx.catalog, name, table)
            || !established_index(grammar, ctx.catalog, index, ix, table, true)
        {
            return None;
        }
        let replacement = ctx.profile.dialect().drop_index_from_tokens(name.text, index.text)?;
        Some(accepted.replace(replacement.strip_suffix(';')?))
    });
    f.actionability = Actionability::NeedsAttention;
    f.confidence = Confidence::High;
    f.severity = if rows >= HIGH_TABLE_ROWS || bytes >= GB { Severity::High } else { Severity::Medium };
    f.impact.score = base_score(f.severity);
    let size = table_size_label(rows, bytes);
    f.impact.set_label(size.clone());
    let words = mysql_ddl::drop_index_words(ix.name, table.name, &qual, &size, &compact_sql(ctx.stmt), edit);
    f.title = words.title;
    f.summary = words.summary;
    f.fix = words.fix;
    f.verify = words.verify;
    push_table_metrics(&mut f, rows, bytes);
    outcome.findings.push(f);
}

fn check_online_alter_table(scope: &AlterTableRuleContext<'_>, outcome: &mut SqlLintOutcome) {
    let ctx = scope.statement;
    let table = scope.table;
    let adds_fk = ctx.upper.windows(2).any(|w| w == ["FOREIGN", "KEY"]);
    if !is_large_table(table)
        || mysql_ddl::uses_online_ddl(ctx.upper)
        || adds_fk
        || outcome.findings[scope.before_count..].iter().any(|f| {
            matches!(
                f.facts.cause,
                Some(FindingCause::TableRewrite | FindingCause::VolatileDefault | FindingCause::RequiredColumn)
            )
        })
    {
        return;
    }
    let rows = table_rows(table);
    let bytes = table_bytes(table);
    let qual = table.qualified();
    let Some(mut f) = lint_finding(
        ctx.check_id,
        ONLINE_DDL_RULE,
        LintSubject::Single(&qual),
        Category::Maintenance,
        subject(SubjectKind::Table, &qual),
        &mut outcome.limitations,
    ) else {
        return;
    };
    let grammar = ctx.profile.grammar();
    let edit = ctx.confirmed.and_then(|confirmed| {
        let mut cursor = confirmed.cursor(ctx.profile);
        let verb = cursor.identifier()?;
        if !verb.text.eq_ignore_ascii_case("ALTER") || !cursor.keyword("TABLE") {
            return None;
        }
        if cursor.keywords(&["IF", "EXISTS"]) || cursor.keyword("ONLY") {
            return None;
        }
        let name = cursor.name()?;
        cursor.keyword("ADD").then_some(())?;
        cursor.keyword("COLUMN");
        cursor.identifier_name()?;
        parse_mysql_column_type(&mut cursor)?;
        if !cursor.keywords(&["NOT", "NULL"]) {
            cursor.keyword("NULL");
        }
        let end = cursor.pos();
        let accepted = confirmed.accept_in_place(verb.start, end, &mut cursor)?;
        established_table(grammar, ctx.catalog, name, table).then(|| accepted.append(mysql_ddl::ALTER_OPTIONS))
    });
    f.actionability = Actionability::NeedsAttention;
    f.confidence = Confidence::High;
    f.severity = if rows >= HIGH_TABLE_ROWS || bytes >= GB { Severity::High } else { Severity::Medium };
    f.impact.score = base_score(f.severity);
    let size = table_size_label(rows, bytes);
    f.impact.set_label(size.clone());
    let words = mysql_ddl::alter_table_words(table.name, &qual, &size, &compact_sql(ctx.stmt), edit);
    f.title = words.title;
    f.summary = words.summary;
    f.fix = words.fix;
    f.verify = words.verify;
    push_table_metrics(&mut f, rows, bytes);
    outcome.findings.push(f);
}

fn parse_mysql_column_type(cursor: &mut RewriteCursor<'_>) -> Option<()> {
    let kind = cursor.identifier()?.text.to_ascii_uppercase();
    if !matches!(
        kind.as_str(),
        "BIGINT"
            | "BINARY"
            | "BIT"
            | "BLOB"
            | "BOOL"
            | "BOOLEAN"
            | "CHAR"
            | "DATE"
            | "DATETIME"
            | "DECIMAL"
            | "DOUBLE"
            | "FLOAT"
            | "INT"
            | "INTEGER"
            | "JSON"
            | "MEDIUMINT"
            | "NUMERIC"
            | "REAL"
            | "SMALLINT"
            | "TEXT"
            | "TIME"
            | "TIMESTAMP"
            | "TINYINT"
            | "VARBINARY"
            | "VARCHAR"
    ) {
        return None;
    }
    if cursor.punctuation('(') {
        cursor.unsigned_integer()?;
        if cursor.punctuation(',') {
            cursor.unsigned_integer()?;
        }
        cursor.punctuation(')').then_some(())?;
    }
    Some(())
}

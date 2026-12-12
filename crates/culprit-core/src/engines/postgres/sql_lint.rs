//! PostgreSQL-family DDL lint rules, syntax facts, and wording (shared by PostgreSQL and YugabyteDB).

use std::collections::HashSet;

use culprit_check_kit::index_findings::subject;
use culprit_check_kit::severity_score as base_score;
use culprit_checks::sql_lint::{
    AlterTableRuleContext, GB, HIGH_TABLE_ROWS, LintStatementContext, LintSubject, LintTable, ScriptTokens,
    SqlLintContribution, SqlLintOutcome, compact_sql, established_index, established_table, find_table, is_large_table,
    lint_finding, push_table_metrics, split_statements, split_top_level_commas, table_bytes, table_matches, table_rows,
    table_size_label, tokenize, unquote_ident_for_grammar,
};
use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{Actionability, Category, Confidence, FindingCause, SubjectKind};
use culprit_model::{Fix, Profile, Severity, t};

pub(crate) const AUTO_GENERATED_COLUMN_KEYWORDS: &[&str] =
    &["SERIAL", "BIGSERIAL", "SMALLSERIAL", "SERIAL4", "SERIAL8", "SERIAL2"];

pub(crate) const VOLATILE_DEFAULT_FUNCTIONS: &[&str] = &[
    "GEN_RANDOM_UUID",
    "UUID_GENERATE_V4",
    "UUID_GENERATE_V1",
    "UUID_GENERATE_V1MC",
    "RANDOM",
    "CLOCK_TIMESTAMP",
    "TIMEOFDAY",
    "UUID",
];

pub(crate) const TYPE_ALIASES: &[(&str, &str)] = &[
    ("int4", "integer"),
    ("serial", "integer"),
    ("int8", "bigint"),
    ("bigserial", "bigint"),
    ("int2", "smallint"),
    ("smallserial", "smallint"),
];

pub(crate) const TYPE_SPEC_ALIASES: &[(&str, &str)] = &[("bit varying", "varbit")];

pub(crate) const NON_COLUMN_ADD_KEYWORDS: &[&str] = &["EXCLUDE"];

pub(crate) const TRANSACTION_BEGIN_KEYWORDS: &[&str] = &["DEFERRABLE"];

pub(crate) static CONTRIBUTION: SqlLintContribution = SqlLintContribution {
    auto_generated_column_keywords: AUTO_GENERATED_COLUMN_KEYWORDS,
    volatile_default_functions: VOLATILE_DEFAULT_FUNCTIONS,
    type_aliases: TYPE_ALIASES,
    type_spec_aliases: TYPE_SPEC_ALIASES,
    non_column_add_keywords: NON_COLUMN_ADD_KEYWORDS,
    alter_add_index_modifiers: &[],
    alter_add_index_keywords: &[],
    column_type_terminators: &[],
    transaction_begin_keywords: TRANSACTION_BEGIN_KEYWORDS,
    supports_bare_column_type_alter: false,
    supports_modify_change_column: false,
    fk_trailing_keywords: &["NOT", "VALID"],
    forbids_online_index_in_transaction: true,
    statement_rules: &[check_concurrent_in_tx, check_create_index, check_drop_index, check_maintenance],
    alter_table_clause_rules: &[check_constraint_additions, check_set_not_null],
    alter_table_post_rules: &[],
};

fn supports_concurrent_index(profile: &Profile, table: Option<&LintTable<'_>>) -> bool {
    let dialect = profile.table_dialect(table.and_then(|table| table.kind));
    dialect.drop_index("s", "t", "i").contains("CONCURRENTLY")
}

fn check_concurrent_in_tx(ctx: &LintStatementContext<'_>, outcome: &mut SqlLintOutcome) {
    if !ctx.in_transaction {
        return;
    }
    let Some(conc_pos) = ctx.upper.iter().position(|t| t == "CONCURRENTLY") else {
        return;
    };
    let head = ctx.upper.first().map(String::as_str).unwrap_or("");
    if !matches!(head, "CREATE" | "DROP" | "REINDEX") {
        return;
    }
    let mut target_pos = conc_pos + 1;
    if ctx.upper.get(target_pos).map(String::as_str) == Some("IF") {
        if ctx.upper.get(target_pos + 1).map(String::as_str) == Some("NOT")
            && ctx.upper.get(target_pos + 2).map(String::as_str) == Some("EXISTS")
        {
            target_pos += 3;
        } else if ctx.upper.get(target_pos + 1).map(String::as_str) == Some("EXISTS") {
            target_pos += 2;
        }
    }
    if ctx.upper.get(target_pos).map(String::as_str) == Some("ON") {
        target_pos += 1;
        if ctx.upper.get(target_pos).map(String::as_str) == Some("ONLY") {
            target_pos += 1;
        }
    }
    let grammar = ctx.profile.grammar();
    let named = ctx
        .tokens
        .get(target_pos)
        .filter(|t| !matches!(t.as_str(), "(" | ")" | ";" | ","))
        .map(|s| unquote_ident_for_grammar(s, grammar));
    let target = named.clone().unwrap_or_else(|| "index".into());
    let kind_word =
        if head == "REINDEX" && ctx.upper[..conc_pos].iter().any(|t| t == "TABLE") { "TABLE" } else { "INDEX" };
    let Some(mut f) = lint_finding(
        ctx.check_id,
        "concurrent-in-tx",
        LintSubject::Single(&target),
        Category::Indexes,
        subject(SubjectKind::Index, &target),
        &mut outcome.limitations,
    ) else {
        return;
    };
    f.actionability = Actionability::NeedsAttention;
    f.confidence = Confidence::High;
    f.severity = Severity::High;
    f.impact.score = base_score(f.severity);
    f.impact.set_label(t!("view.sql_lint.concurrent_in_tx.impact"));
    f.title = t!(
        "view.sql_lint.concurrent_in_tx.title",
        statement = format!("{head} {kind_word} CONCURRENTLY"),
        target = named.unwrap_or_else(|| t!("view.sql_lint.concurrent_in_tx.unnamed"))
    );
    f.summary = t!("view.sql_lint.concurrent_in_tx.summary", sql = compact_sql(ctx.stmt));
    f.fix = Some(Fix { summary: t!("view.sql_lint.concurrent_in_tx.fix"), sql: None, cost: None });
    f.verify = vec![t!("view.sql_lint.concurrent_in_tx.verify")];
    outcome.findings.push(f);
}

fn check_create_index(ctx: &LintStatementContext<'_>, outcome: &mut SqlLintOutcome) {
    if ctx.upper.first().map(String::as_str) != Some("CREATE") {
        return;
    }
    let Some(idx_pos) = ctx.upper.iter().position(|t| t == "INDEX") else {
        return;
    };
    if idx_pos > 3 || ctx.upper.iter().any(|t| t == "CONCURRENTLY") {
        return;
    }
    let Some(on_pos) = ctx.upper.iter().position(|t| t == "ON") else {
        return;
    };
    let after_on = if ctx.upper.get(on_pos + 1).map(String::as_str) == Some("ONLY") { on_pos + 2 } else { on_pos + 1 };
    let Some(raw_table) = ctx.tokens.get(after_on) else {
        return;
    };
    let grammar = ctx.profile.grammar();
    let Some(table) = find_table(ctx.catalog, raw_table, grammar) else {
        return;
    };
    if !is_large_table(table) || !supports_concurrent_index(ctx.profile, Some(table)) {
        return;
    }
    let rows = table_rows(table);
    let bytes = table_bytes(table);
    let fix_sql = if ctx.in_transaction {
        None
    } else {
        ctx.confirmed.and_then(|confirmed| {
            let mut cursor = confirmed.cursor(ctx.profile);
            let verb = cursor.identifier()?;
            if !verb.text.eq_ignore_ascii_case("CREATE") {
                return None;
            }
            cursor.keyword("UNIQUE");
            cursor.keyword("INDEX").then_some(())?;
            let index_keyword_end = cursor.pos();
            cursor.keywords(&["IF", "NOT", "EXISTS"]);
            cursor.identifier_name()?;
            cursor.keyword("ON").then_some(())?;
            cursor.keyword("ONLY");
            let name = cursor.name()?;
            cursor.keys(true)?;
            let end = cursor.pos();
            let edit = confirmed.accept_in_place(verb.start, end, &mut cursor)?;
            established_table(grammar, ctx.catalog, name, table)
                .then(|| edit.insert(index_keyword_end, " CONCURRENTLY"))
        })
    };
    let qual = table.qualified();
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
    let size = table_size_label(rows, bytes);
    f.impact.set_label(size.clone());
    f.title = t!("view.sql_lint.create_index.postgres.title", table = table.name, size = &size);
    f.summary =
        t!("view.sql_lint.create_index.postgres.summary", sql = compact_sql(ctx.stmt), table = &qual, size = size);
    f.fix = Some(Fix {
        summary: t!("view.sql_lint.create_index.postgres.fix"),
        sql: fix_sql.map(culprit_model::SuggestedSql::user_statement),
        cost: Some(t!("view.sql_lint.create_index.postgres.cost")),
    });
    f.verify = vec![t!("view.sql_lint.create_index.verify")];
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
    if !supports_concurrent_index(ctx.profile, Some(table)) || ctx.upper.iter().any(|t| t == "CONCURRENTLY") {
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
    f.actionability = Actionability::NeedsAttention;
    f.confidence = Confidence::High;
    f.severity = if rows >= HIGH_TABLE_ROWS || bytes >= GB { Severity::High } else { Severity::Medium };
    f.impact.score = base_score(f.severity);
    let size = table_size_label(rows, bytes);
    f.impact.set_label(size.clone());
    let edit = if ctx.in_transaction {
        None
    } else {
        ctx.confirmed.and_then(|confirmed| {
            let mut cursor = confirmed.cursor(ctx.profile);
            let verb = cursor.identifier()?;
            if !verb.text.eq_ignore_ascii_case("DROP") {
                return None;
            }
            let leading_comments = cursor.comments();
            cursor.keyword("INDEX").then_some(())?;
            cursor.keywords(&["IF", "EXISTS"]);
            let name = cursor.name()?;
            let end = cursor.pos();
            let accepted = confirmed.accept_restructure(verb.start, end, leading_comments, &mut cursor)?;
            established_index(grammar, ctx.catalog, name, ix, table, false)
                .then(|| accepted.replace(&format!("DROP INDEX CONCURRENTLY IF EXISTS {}", name.text)))
        })
    };
    f.title = t!("view.sql_lint.drop_index.postgres.title", index = ix.name, table = table.name, size = &size);
    f.summary = t!(
        "view.sql_lint.drop_index.postgres.summary",
        sql = compact_sql(ctx.stmt),
        index = ix.name,
        table = &qual,
        size = size
    );
    f.fix = Some(Fix {
        summary: t!("view.sql_lint.drop_index.postgres.fix"),
        sql: edit.map(culprit_model::SuggestedSql::user_statement),
        cost: Some(t!("view.sql_lint.drop_index.postgres.cost")),
    });
    f.verify = vec![t!("view.sql_lint.drop_index.postgres.verify")];
    push_table_metrics(&mut f, rows, bytes);
    outcome.findings.push(f);
}

fn check_maintenance(ctx: &LintStatementContext<'_>, outcome: &mut SqlLintOutcome) {
    let grammar = ctx.profile.grammar();
    match ctx.upper.first().map(String::as_str) {
        Some("VACUUM") => {
            let mut pos = 1;
            let mut is_full = false;
            if ctx.upper.get(pos).map(String::as_str) == Some("(") {
                let mut depth = 0usize;
                for (i, tok) in ctx.upper.iter().enumerate().skip(pos) {
                    match tok.as_str() {
                        "(" => depth += 1,
                        ")" => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                pos = i + 1;
                                break;
                            }
                        }
                        "FULL" if depth == 1 => {
                            is_full = true;
                        }
                        _ => {}
                    }
                }
            } else {
                while let Some(tok) = ctx.upper.get(pos).map(String::as_str) {
                    if tok == "FULL" {
                        is_full = true;
                        pos += 1;
                    } else if matches!(tok, "FREEZE" | "VERBOSE" | "ANALYZE" | "ANALYSE") {
                        pos += 1;
                    } else {
                        break;
                    }
                }
            }
            if !is_full {
                return;
            }
            let Some(raw_table) = ctx.tokens.get(pos) else { return };
            let Some(table) = find_table(ctx.catalog, raw_table, grammar).filter(|t| is_large_table(t)) else {
                return;
            };
            let rows = table_rows(table);
            let bytes = table_bytes(table);
            let qual = table.qualified();
            let Some(mut f) = lint_finding(
                ctx.check_id,
                "vacuum-full",
                LintSubject::Single(&qual),
                Category::Maintenance,
                subject(SubjectKind::Table, &qual),
                &mut outcome.limitations,
            ) else {
                return;
            };
            let edit = ctx.confirmed.and_then(|confirmed| {
                let mut cursor = confirmed.cursor(ctx.profile);
                let verb = cursor.identifier()?;
                if !verb.text.eq_ignore_ascii_case("VACUUM") {
                    return None;
                }
                let leading_comments = cursor.comments();
                let parens = cursor.punctuation('(');
                cursor.keyword("FULL").then_some(())?;
                if !parens || cursor.punctuation(',') {
                    let analyze = cursor.keyword("ANALYZE") || cursor.keyword("ANALYSE");
                    if parens && !analyze {
                        return None;
                    }
                }
                if parens && !cursor.punctuation(')') {
                    return None;
                }
                let name = cursor.name()?;
                let end = cursor.pos();
                let accepted = confirmed.accept_restructure(verb.start, end, leading_comments, &mut cursor)?;
                established_table(grammar, ctx.catalog, name, table)
                    .then(|| accepted.replace(&format!("VACUUM (ANALYZE) {}", name.text)))
            });
            f.actionability = Actionability::NeedsAttention;
            f.confidence = Confidence::High;
            f.severity = Severity::High;
            f.impact.score = base_score(f.severity);
            let size = table_size_label(rows, bytes);
            f.impact.set_label(size.clone());
            f.title = t!("view.sql_lint.vacuum_full.title", table = table.name, size = &size);
            f.summary =
                t!("view.sql_lint.vacuum_full.summary", sql = compact_sql(ctx.stmt), table = &qual, size = size);
            f.fix = Some(Fix {
                summary: t!("view.sql_lint.vacuum_full.fix"),
                sql: edit.map(culprit_model::SuggestedSql::user_statement),
                cost: None,
            });
            push_table_metrics(&mut f, rows, bytes);
            f.verify = vec![t!("view.sql_lint.vacuum_full.verify")];
            outcome.findings.push(f);
        }
        Some("CLUSTER") => {
            let mut pos = 1;
            if ctx.upper.get(pos).map(String::as_str) == Some("VERBOSE") {
                pos += 1;
            }
            let Some(raw_table) = ctx.tokens.get(pos) else { return };
            let Some(table) = find_table(ctx.catalog, raw_table, grammar).filter(|t| is_large_table(t)) else {
                return;
            };
            let rows = table_rows(table);
            let bytes = table_bytes(table);
            let qual = table.qualified();
            let Some(mut f) = lint_finding(
                ctx.check_id,
                "cluster",
                LintSubject::Single(&qual),
                Category::Maintenance,
                subject(SubjectKind::Table, &qual),
                &mut outcome.limitations,
            ) else {
                return;
            };
            f.actionability = Actionability::NeedsAttention;
            f.confidence = Confidence::High;
            f.severity = Severity::High;
            f.impact.score = base_score(f.severity);
            let size = table_size_label(rows, bytes);
            f.impact.set_label(size.clone());
            f.title = t!("view.sql_lint.cluster.title", table = table.name, size = &size);
            f.summary = t!("view.sql_lint.cluster.summary", sql = compact_sql(ctx.stmt), table = &qual, size = size);
            f.fix = Some(Fix { summary: t!("view.sql_lint.cluster.fix"), sql: None, cost: None });
            push_table_metrics(&mut f, rows, bytes);
            f.verify = vec![t!("view.sql_lint.cluster.verify")];
            outcome.findings.push(f);
        }
        Some("REINDEX") => {
            if ctx.upper.iter().any(|t| t == "CONCURRENTLY") {
                return;
            }
            let mut pos = 1;
            if ctx.upper.get(pos).map(String::as_str) == Some("(") {
                let mut depth = 0usize;
                for (i, tok) in ctx.upper.iter().enumerate().skip(pos) {
                    match tok.as_str() {
                        "(" => depth += 1,
                        ")" => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                pos = i + 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
            let kind = ctx.upper.get(pos).map(String::as_str).unwrap_or("");
            let Some(raw_target) = ctx.tokens.get(pos + 1) else { return };
            match kind {
                "TABLE" => {
                    let Some(table) = find_table(ctx.catalog, raw_target, grammar).filter(|t| is_large_table(t)) else {
                        return;
                    };
                    if !supports_concurrent_index(ctx.profile, Some(table)) {
                        return;
                    }
                    let rows = table_rows(table);
                    let bytes = table_bytes(table);
                    let qual = table.qualified();
                    let Some(mut f) = lint_finding(
                        ctx.check_id,
                        "blocking-reindex",
                        LintSubject::Single(&qual),
                        Category::Indexes,
                        subject(SubjectKind::Table, &qual),
                        &mut outcome.limitations,
                    ) else {
                        return;
                    };
                    let edit = if ctx.in_transaction {
                        None
                    } else {
                        ctx.confirmed.and_then(|confirmed| {
                            let mut cursor = confirmed.cursor(ctx.profile);
                            let verb = cursor.identifier()?;
                            if !verb.text.eq_ignore_ascii_case("REINDEX") {
                                return None;
                            }
                            let leading_comments = cursor.comments();
                            cursor.keyword("TABLE").then_some(())?;
                            let name = cursor.name()?;
                            let end = cursor.pos();
                            let accepted =
                                confirmed.accept_restructure(verb.start, end, leading_comments, &mut cursor)?;
                            established_table(grammar, ctx.catalog, name, table)
                                .then(|| accepted.replace(&format!("REINDEX TABLE CONCURRENTLY {}", name.text)))
                        })
                    };
                    f.actionability = Actionability::NeedsAttention;
                    f.confidence = Confidence::High;
                    f.severity = if rows >= HIGH_TABLE_ROWS || bytes >= GB { Severity::High } else { Severity::Medium };
                    f.impact.score = base_score(f.severity);
                    let size = table_size_label(rows, bytes);
                    f.impact.set_label(size.clone());
                    f.title = t!("view.sql_lint.reindex_table.title", table = table.name, size = &size);
                    f.summary = t!(
                        "view.sql_lint.reindex_table.summary",
                        sql = compact_sql(ctx.stmt),
                        table = &qual,
                        size = size
                    );
                    f.fix = Some(Fix {
                        summary: t!("view.sql_lint.reindex_table.fix"),
                        sql: edit.map(culprit_model::SuggestedSql::user_statement),
                        cost: Some(t!("view.sql_lint.reindex.cost")),
                    });
                    push_table_metrics(&mut f, rows, bytes);
                    f.verify = vec![t!("view.sql_lint.reindex_table.verify")];
                    outcome.findings.push(f);
                }
                "INDEX" => {
                    let idx_clean = unquote_ident_for_grammar(raw_target, grammar);
                    let idx_leaf = idx_clean.rsplit('.').next().unwrap_or(&idx_clean);
                    let Some(ix) = ctx.catalog.indexes.iter().find(|i| i.name.eq_ignore_ascii_case(idx_leaf)) else {
                        return;
                    };
                    let Some(table) = ctx.catalog.table(ix.schema, ix.table).filter(|t| is_large_table(t)) else {
                        return;
                    };
                    if !supports_concurrent_index(ctx.profile, Some(table)) {
                        return;
                    }
                    let rows = table_rows(table);
                    let bytes = table_bytes(table);
                    let qual = table.qualified();
                    let Some(mut f) = lint_finding(
                        ctx.check_id,
                        "blocking-reindex",
                        LintSubject::Single(ix.name),
                        Category::Indexes,
                        subject(SubjectKind::Index, format!("{qual}.{}", ix.name)),
                        &mut outcome.limitations,
                    ) else {
                        return;
                    };
                    let edit = if ctx.in_transaction {
                        None
                    } else {
                        ctx.confirmed.and_then(|confirmed| {
                            let mut cursor = confirmed.cursor(ctx.profile);
                            let verb = cursor.identifier()?;
                            if !verb.text.eq_ignore_ascii_case("REINDEX") {
                                return None;
                            }
                            let leading_comments = cursor.comments();
                            cursor.keyword("INDEX").then_some(())?;
                            let name = cursor.name()?;
                            let end = cursor.pos();
                            let accepted =
                                confirmed.accept_restructure(verb.start, end, leading_comments, &mut cursor)?;
                            established_index(grammar, ctx.catalog, name, ix, table, false)
                                .then(|| accepted.replace(&format!("REINDEX INDEX CONCURRENTLY {}", name.text)))
                        })
                    };
                    f.actionability = Actionability::NeedsAttention;
                    f.confidence = Confidence::High;
                    f.severity = if rows >= HIGH_TABLE_ROWS || bytes >= GB { Severity::High } else { Severity::Medium };
                    f.impact.score = base_score(f.severity);
                    let size = table_size_label(rows, bytes);
                    f.impact.set_label(size.clone());
                    f.title =
                        t!("view.sql_lint.reindex_index.title", index = ix.name, table = table.name, size = &size);
                    f.summary = t!(
                        "view.sql_lint.reindex_index.summary",
                        sql = compact_sql(ctx.stmt),
                        index = ix.name,
                        table = &qual,
                        size = size
                    );
                    f.fix = Some(Fix {
                        summary: t!("view.sql_lint.reindex_index.fix"),
                        sql: edit.map(culprit_model::SuggestedSql::user_statement),
                        cost: Some(t!("view.sql_lint.reindex.cost")),
                    });
                    push_table_metrics(&mut f, rows, bytes);
                    f.verify = vec![t!("view.sql_lint.reindex_index.verify")];
                    outcome.findings.push(f);
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn check_constraint_additions(
    scope: &AlterTableRuleContext<'_>,
    tokens: &[String],
    upper: &[String],
    _had_rewrite: bool,
    outcome: &mut SqlLintOutcome,
) {
    if upper.first().map(String::as_str) != Some("ADD") {
        return;
    }
    let grammar = scope.statement.profile.grammar();
    let table = scope.table;
    let rows = table_rows(table);
    let bytes = table_bytes(table);
    let qual = table.qualified();
    let is_fk = upper.windows(2).any(|w| w == ["FOREIGN", "KEY"]);
    let is_check = upper.iter().any(|t| t == "CHECK");
    let has_not_valid = upper.windows(2).any(|w| w == ["NOT", "VALID"]);
    let is_unique = upper.iter().any(|t| t == "UNIQUE");
    let is_pk = upper.windows(2).any(|w| w == ["PRIMARY", "KEY"]);
    let has_using_index = upper.windows(2).any(|w| w == ["USING", "INDEX"]);
    let constraint_token = tokens.get(2).filter(|_| upper.get(1).is_some_and(|word| word == "CONSTRAINT"));
    let constraint_display = |kind: &str| {
        constraint_token.map_or_else(
            || kind.to_ascii_lowercase().replace(' ', "-"),
            |token| unquote_ident_for_grammar(token, grammar),
        )
    };
    let constraint_sql = constraint_token.map_or("<constraint_name>", String::as_str);
    if (is_fk || is_check) && !has_not_valid {
        let kind = if is_fk { "FOREIGN KEY" } else { "CHECK" };
        let cname = constraint_display(kind);
        let Some(mut f) = lint_finding(
            scope.statement.check_id,
            "unvalidated-constraint",
            LintSubject::Named(&qual, &cname),
            Category::Maintenance,
            subject(SubjectKind::Table, &qual),
            &mut outcome.limitations,
        ) else {
            return;
        };
        f.actionability = Actionability::NeedsAttention;
        f.confidence = Confidence::High;
        f.severity = if rows >= HIGH_TABLE_ROWS || bytes >= GB { Severity::High } else { Severity::Medium };
        f.impact.score = base_score(f.severity);
        let size = table_size_label(rows, bytes);
        f.impact.set_label(size.clone());
        f.title = t!("view.sql_lint.unvalidated_constraint.title", kind = kind, table = table.name, size = &size);
        f.summary = t!(
            "view.sql_lint.unvalidated_constraint.summary",
            sql = compact_sql(scope.statement.stmt),
            kind = kind,
            table = &qual,
            size = size,
            name = table.name
        );
        f.fix = Some(Fix {
            summary: t!(
                "view.sql_lint.unvalidated_constraint.fix",
                kind = kind,
                validate = format!("ALTER TABLE {} VALIDATE CONSTRAINT {};", scope.table_token, constraint_sql)
            ),
            sql: None,
            cost: None,
        });
        push_table_metrics(&mut f, rows, bytes);
        f.verify = vec![t!("view.sql_lint.unvalidated_constraint.verify")];
        outcome.findings.push(f);
    } else if (is_unique || is_pk) && !has_using_index {
        let kind = if is_pk { "PRIMARY KEY" } else { "UNIQUE" };
        let cname = constraint_display(kind);
        let Some(mut f) = lint_finding(
            scope.statement.check_id,
            "blocking-unique-constraint",
            LintSubject::Named(&qual, &cname),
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
        let size = table_size_label(rows, bytes);
        f.impact.set_label(size.clone());
        f.title = t!("view.sql_lint.blocking_unique.title", kind = kind, table = table.name, size = &size);
        f.summary = t!(
            "view.sql_lint.blocking_unique.summary",
            sql = compact_sql(scope.statement.stmt),
            kind = kind,
            table = &qual,
            size = size,
            name = table.name
        );
        f.fix = Some(Fix {
            summary: t!(
                "view.sql_lint.blocking_unique.fix",
                attach = format!(
                    "ALTER TABLE {} ADD CONSTRAINT {} {kind} USING INDEX <index_name>;",
                    scope.table_token, constraint_sql
                )
            ),
            sql: None,
            cost: None,
        });
        push_table_metrics(&mut f, rows, bytes);
        f.verify = vec![t!("view.sql_lint.blocking_unique.verify")];
        outcome.findings.push(f);
    }
}

fn check_set_not_null(
    scope: &AlterTableRuleContext<'_>,
    _tokens: &[String],
    upper: &[String],
    had_rewrite: bool,
    outcome: &mut SqlLintOutcome,
) {
    if had_rewrite || upper.first().map(String::as_str) != Some("ALTER") {
        return;
    }
    if !upper.windows(3).any(|w| w == ["SET", "NOT", "NULL"]) {
        return;
    }
    let table = scope.table;
    let qual = table.qualified();
    if outcome.findings[scope.before_count..]
        .iter()
        .any(|f| f.facts.cause == Some(FindingCause::ConstraintValidation) && f.subject.name == qual)
    {
        return;
    }
    let grammar = scope.statement.profile.grammar();
    let validated = scope
        .statement
        .script_state
        .get_or_init(|| Box::new(collect_validated_constraint_tables(scope.statement.script_tokens, grammar)))
        .downcast_ref::<Vec<String>>()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if validated.iter().any(|raw| table_matches(table, raw, grammar)) {
        return;
    }
    let rows = table_rows(table);
    let bytes = table_bytes(table);
    let Some(mut f) = lint_finding(
        scope.statement.check_id,
        "set-not-null",
        LintSubject::Single(&qual),
        Category::Maintenance,
        subject(SubjectKind::Table, &qual),
        &mut outcome.limitations,
    ) else {
        return;
    };
    f.facts.cause = Some(FindingCause::ConstraintValidation);
    f.actionability = Actionability::NeedsAttention;
    f.confidence = Confidence::High;
    f.severity = Severity::Medium;
    f.impact.score = base_score(f.severity);
    let size = table_size_label(rows, bytes);
    f.impact.set_label(size.clone());
    f.title = t!("view.sql_lint.set_not_null.title", table = table.name, size = &size);
    f.summary =
        t!("view.sql_lint.set_not_null.summary", sql = compact_sql(scope.statement.stmt), table = &qual, size = size);
    f.fix = Some(Fix { summary: t!("view.sql_lint.set_not_null.fix"), sql: None, cost: None });
    push_table_metrics(&mut f, rows, bytes);
    f.verify = vec![t!("view.sql_lint.set_not_null.verify")];
    outcome.findings.push(f);
}

fn collect_validated_constraint_tables(
    script_tokens: &[Option<ScriptTokens>],
    grammar: &culprit_model::dialect::GrammarProfile,
) -> Vec<String> {
    let mut fk_constraints = HashSet::new();
    for entry in script_tokens.iter().flatten() {
        for (clause_tokens, clause_upper) in split_top_level_commas(&entry.tokens, &entry.upper) {
            if clause_upper.windows(2).any(|w| w == ["FOREIGN", "KEY"]) {
                for (i, w) in clause_upper.windows(2).enumerate() {
                    if w[0] == "CONSTRAINT" {
                        fk_constraints
                            .insert(unquote_ident_for_grammar(&clause_tokens[i + 1], grammar).to_ascii_lowercase());
                    }
                }
            }
        }
    }
    let mut tables = Vec::new();
    for entry in script_tokens.iter().flatten() {
        let tokens = &entry.tokens;
        let upper = &entry.upper;
        if upper.first().map(String::as_str) == Some("ALTER")
            && upper.get(1).map(String::as_str) == Some("TABLE")
            && let Some(val_pos) = upper.windows(2).position(|w| w == ["VALIDATE", "CONSTRAINT"])
        {
            let cname = tokens
                .get(val_pos + 2)
                .map(|c| unquote_ident_for_grammar(c, grammar).to_ascii_lowercase())
                .unwrap_or_default();
            if !cname.is_empty() && fk_constraints.contains(&cname) {
                continue;
            }
            let mut pos = 2;
            if upper.get(pos).map(String::as_str) == Some("IF")
                && upper.get(pos + 1).map(String::as_str) == Some("EXISTS")
            {
                pos += 2;
            }
            if upper.get(pos).map(String::as_str) == Some("ONLY") {
                pos += 1;
            }
            if let Some(raw_table) = tokens.get(pos) {
                tables.push(raw_table.clone());
            }
        }
    }
    tables
}

/// Whether a PostgreSQL-family maintenance fix already includes a `VACUUM ... ANALYZE` option (never matching
/// quoted table names or comments).
pub(crate) fn vacuum_refreshes_statistics(sql: &str, grammar: &GrammarProfile) -> bool {
    split_statements(sql, grammar).iter().any(|stmt| {
        let Some(tokens) = tokenize(stmt, grammar) else { return false };
        let upper: Vec<String> = tokens.iter().map(|t| t.to_ascii_uppercase()).collect();
        if upper.first().map(String::as_str) != Some("VACUUM") {
            return false;
        }
        if upper.get(1).map(String::as_str) == Some("(") {
            let mut depth = 0usize;
            for tok in upper.iter().skip(1) {
                match tok.as_str() {
                    "(" => depth += 1,
                    ")" => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            break;
                        }
                    }
                    "ANALYZE" | "ANALYSE" if depth == 1 => return true,
                    _ => {}
                }
            }
            false
        } else {
            let mut pos = 1;
            while let Some(tok) = upper.get(pos).map(String::as_str) {
                if matches!(tok, "ANALYZE" | "ANALYSE") {
                    return true;
                }
                if matches!(tok, "FULL" | "FREEZE" | "VERBOSE") {
                    pos += 1;
                } else {
                    break;
                }
            }
            false
        }
    })
}

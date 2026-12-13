//! Portable `DROP TABLE`, `TRUNCATE`, active workload reference, and script-index collection helpers.

use culprit_check_kit::index_findings::subject;
use culprit_check_kit::severity_score as base_score;
use culprit_check_kit::sql_lint::{
    LintStatementContext, LintSubject, LintTable, ScriptTokens, SqlLintContribution, SqlLintOutcome, compact_sql,
    find_table, is_large_table, lint_finding, parse_paren_list, push_table_metrics, split_top_level_commas,
    table_bytes, table_rows, table_size_label,
};
use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{Actionability, Category, Confidence, SubjectKind};
use culprit_model::{Fix, Severity, t};

pub(super) fn check_drop_or_truncate(ctx: &LintStatementContext<'_>, outcome: &mut SqlLintOutcome) {
    match ctx.upper.first().map(String::as_str) {
        Some("DROP") if ctx.upper.get(1).map(String::as_str) == Some("TABLE") => {
            let mut pos = 2;
            if ctx.upper.get(pos).map(String::as_str) == Some("IF")
                && ctx.upper.get(pos + 1).map(String::as_str) == Some("EXISTS")
            {
                pos += 2;
            }
            if let Some(raw_table) = ctx.tokens.get(pos)
                && let Some(table) = find_table(ctx.catalog, raw_table, ctx.profile.grammar())
            {
                check_workload_references(ctx, table, None, "DROP TABLE", outcome);
            }
        }
        Some("TRUNCATE") => {
            let mut pos = 1;
            if ctx.upper.get(pos).map(String::as_str) == Some("TABLE") {
                pos += 1;
            }
            if ctx.upper.get(pos).map(String::as_str) == Some("ONLY") {
                pos += 1;
            }
            let Some(raw_table) = ctx.tokens.get(pos) else { return };
            let Some(table) = find_table(ctx.catalog, raw_table, ctx.profile.grammar()).filter(|t| is_large_table(t))
            else {
                return;
            };
            let rows = table_rows(table);
            let bytes = table_bytes(table);
            let qual = table.qualified();
            let Some(mut f) = lint_finding(
                ctx.check_id,
                "truncate",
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
            f.title = t!("view.sql_lint.truncate.title", table = table.name, size = &size);
            f.summary = t!("view.sql_lint.truncate.summary", sql = compact_sql(ctx.stmt), table = &qual, size = size);
            push_table_metrics(&mut f, rows, bytes);
            f.verify = vec![t!("view.sql_lint.truncate.verify")];
            outcome.findings.push(f);
        }
        _ => {}
    }
}

pub(super) fn check_workload_references(
    ctx: &LintStatementContext<'_>,
    table: &LintTable<'_>,
    column: Option<&str>,
    action: &str,
    outcome: &mut SqlLintOutcome,
) {
    let active = ctx.workload.active_queries_touching_with_limitations(
        table.schema,
        table.name,
        column,
        &mut outcome.limitations,
    );
    if active.is_empty() {
        return;
    }
    let qual = table.qualified();
    let subject_key = match column {
        Some(col) => LintSubject::Qualified(&qual, col),
        None => LintSubject::Single(&qual),
    };
    let target_short = match column {
        Some(col) => format!("{}.{col}", table.name),
        None => table.name.to_owned(),
    };
    let Some(mut f) = lint_finding(
        ctx.check_id,
        "workload-break",
        subject_key,
        Category::Queries,
        subject(SubjectKind::Table, &qual),
        &mut outcome.limitations,
    ) else {
        return;
    };
    f.actionability = Actionability::NeedsAttention;
    f.confidence = Confidence::High;
    f.severity = Severity::High;
    f.impact.score = base_score(f.severity);
    // A count of statements, written as it is ("1234", not "1.2K").
    let (n, count) = (active.len(), active.len().to_string());
    f.impact.set_label(t!("view.sql_lint.workload_break.impact", n = n, count = &count));
    f.queries = active;
    f.title = t!("view.sql_lint.workload_break.title", action = action, target = &target_short, n = n, count = &count);
    f.summary = t!(
        "view.sql_lint.workload_break.summary",
        sql = compact_sql(ctx.stmt),
        action = action,
        target = &target_short,
        n = n,
        count = count
    );
    f.fix = Some(Fix {
        summary: t!("view.sql_lint.workload_break.fix", target = &target_short, action = action),
        sql: None,
        cost: None,
    });
    f.verify = vec![t!("view.sql_lint.workload_break.verify", target = &target_short, action = action)];
    outcome.findings.push(f);
}

pub(super) fn collect_script_indexes(
    script_tokens: &[Option<ScriptTokens>],
    grammar: &GrammarProfile,
    contribution: &SqlLintContribution,
) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for entry in script_tokens.iter().flatten() {
        collect_statement_indexes(&entry.tokens, &entry.upper, grammar, contribution, &mut out);
    }
    out
}

pub(super) fn collect_statement_indexes(
    tokens: &[String],
    upper: &[String],
    grammar: &GrammarProfile,
    contribution: &SqlLintContribution,
    out: &mut Vec<(String, Vec<String>)>,
) {
    match upper.first().map(String::as_str) {
        Some("CREATE") => {
            if !upper.iter().take(4).any(|t| t == "INDEX") {
                return;
            }
            let Some(on_pos) = upper.iter().position(|t| t == "ON") else {
                return;
            };
            let after_on =
                if upper.get(on_pos + 1).map(String::as_str) == Some("ONLY") { on_pos + 2 } else { on_pos + 1 };
            let Some(table) = tokens.get(after_on) else {
                return;
            };
            let mut col_start = after_on + 1;
            if upper.get(col_start).map(String::as_str) == Some("USING") {
                col_start += 2;
            }
            if let Some((cols, _)) = parse_paren_list(tokens, col_start, grammar) {
                out.push((table.clone(), cols));
            }
        }
        Some("ALTER") if upper.get(1).map(String::as_str) == Some("TABLE") => {
            let mut pos = 2;
            if upper.get(pos).map(String::as_str) == Some("IF")
                && upper.get(pos + 1).map(String::as_str) == Some("EXISTS")
            {
                pos += 2;
            }
            if upper.get(pos).map(String::as_str) == Some("ONLY") {
                pos += 1;
            }
            let Some(table) = tokens.get(pos) else {
                return;
            };
            for (clause_tokens, clause_upper) in split_top_level_commas(&tokens[pos + 1..], &upper[pos + 1..]) {
                if clause_upper.first().map(String::as_str) != Some("ADD") {
                    continue;
                }
                let mut idx = 1;
                if let Some(modifier) = clause_upper.get(idx).map(String::as_str)
                    && (modifier == "UNIQUE"
                        || contribution.alter_add_index_modifiers.iter().any(|kw| kw.eq_ignore_ascii_case(modifier)))
                {
                    idx += 1;
                }
                let is_index_kw = clause_upper.get(idx).map(String::as_str).is_some_and(|kw| {
                    kw == "INDEX" || contribution.alter_add_index_keywords.iter().any(|k| k.eq_ignore_ascii_case(kw))
                });
                if !is_index_kw {
                    continue;
                }
                idx += 1;
                if clause_upper.get(idx).map(String::as_str) == Some("IF")
                    && clause_upper.get(idx + 1).map(String::as_str) == Some("NOT")
                    && clause_upper.get(idx + 2).map(String::as_str) == Some("EXISTS")
                {
                    idx += 3;
                }
                // Optional index name before '(' or 'USING'.
                if clause_tokens.get(idx).is_some_and(|t| t != "(" && !t.eq_ignore_ascii_case("USING")) {
                    idx += 1;
                }
                if clause_upper.get(idx).map(String::as_str) == Some("USING") {
                    idx += 2;
                }
                if let Some((cols, _)) = parse_paren_list(clause_tokens, idx, grammar) {
                    out.push((table.clone(), cols));
                }
            }
        }
        _ => {}
    }
}

//! PostgreSQL-family DDL lint rules, syntax facts, and wording (shared by PostgreSQL and YugabyteDB).

use std::collections::HashSet;

use culprit_check_kit::index_findings::subject;
use culprit_check_kit::severity_score as base_score;
use culprit_check_kit::sql_lint::{
    AlterTableClause, AlterTableRuleContext, GB, HIGH_TABLE_ROWS, IndexTarget, LintStatementContext, LintSubject,
    LintTable, RewriteCursor, ScriptTokens, SqlLintContribution, SqlLintOutcome, compact_sql, established_index,
    established_table, find_table, is_large_table, lint_finding, push_table_metrics, split_top_level_commas,
    table_bytes, table_matches, table_rows, table_size_label, unquote_ident_for_grammar,
};
use culprit_model::finding::{Actionability, Category, Confidence, FindingCause, SubjectKind};
use culprit_model::{Fix, Profile, Severity, t};
use family_knowledge::sql_lint::{
    AUTO_GENERATED_COLUMN_KEYWORDS, NON_COLUMN_ADD_KEYWORDS, TRANSACTION_BEGIN_KEYWORDS, TYPE_ALIASES,
    TYPE_SPEC_ALIASES, VOLATILE_DEFAULT_FUNCTIONS, vacuum_refreshes_statistics,
};

pub static CONTRIBUTION: SqlLintContribution = SqlLintContribution {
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
    fix_refreshes_statistics: Some(vacuum_refreshes_statistics),
    statement_rules: &[check_concurrent_in_tx, check_create_index, check_drop_index, check_maintenance],
    alter_table_rules: &[check_large_table_changes],
};

fn supports_concurrent_index(profile: &Profile, table: &LintTable<'_>) -> bool {
    profile.table_dialect(table.kind).online_index_ddl() == culprit_model::OnlineIndexDdlKind::Concurrently
}

fn blocking_ddl_severity(rows: f64, bytes: f64) -> Severity {
    if rows >= HIGH_TABLE_ROWS || bytes >= GB { Severity::High } else { Severity::Medium }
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
    if !is_large_table(table) || !supports_concurrent_index(ctx.profile, table) {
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
    f.severity = blocking_ddl_severity(rows, bytes);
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
    let Some(IndexTarget { index: ix, table }) = ctx.drop_index_target().filter(|target| is_large_table(target.table))
    else {
        return;
    };
    let grammar = ctx.profile.grammar();
    if !supports_concurrent_index(ctx.profile, table) || ctx.upper.iter().any(|t| t == "CONCURRENTLY") {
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
    f.severity = blocking_ddl_severity(rows, bytes);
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

enum MaintenanceTarget<'a> {
    VacuumFull(&'a LintTable<'a>),
    Cluster(&'a LintTable<'a>),
    ReindexTable(&'a LintTable<'a>),
    ReindexIndex(IndexTarget<'a>),
}

impl<'a> MaintenanceTarget<'a> {
    fn resolve(ctx: &LintStatementContext<'a>) -> Option<Self> {
        let grammar = ctx.profile.grammar();
        let table_at = |pos: usize| find_table(ctx.catalog, ctx.tokens.get(pos)?, grammar);
        match ctx.upper.first()?.as_str() {
            "VACUUM" => table_at(vacuum_full_target(ctx.upper)?).map(Self::VacuumFull),
            "CLUSTER" => {
                let verbose = ctx.upper.get(1).is_some_and(|t| t == "VERBOSE");
                table_at(if verbose { 2 } else { 1 }).map(Self::Cluster)
            }
            "REINDEX" if !ctx.upper.iter().any(|t| t == "CONCURRENTLY") => {
                let pos = after_maintenance_options(ctx.upper)?;
                match ctx.upper.get(pos)?.as_str() {
                    "TABLE" => table_at(pos + 1).map(Self::ReindexTable),
                    "INDEX" => {
                        ctx.catalog.index_target(grammar, ctx.tokens.get(pos + 1)?, None).map(Self::ReindexIndex)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn table(&self) -> &'a LintTable<'a> {
        match self {
            Self::VacuumFull(table) | Self::Cluster(table) | Self::ReindexTable(table) => table,
            Self::ReindexIndex(target) => target.table,
        }
    }

    fn is_reindex(&self) -> bool {
        matches!(self, Self::ReindexTable(_) | Self::ReindexIndex(_))
    }

    /// The diagnostic may recognize more syntax than we can safely replace.
    /// Require the entire original statement and the exact catalog owner for an edit.
    fn edit(&self, ctx: &LintStatementContext<'_>) -> Option<String> {
        let confirmed = ctx.confirmed?;
        let mut cursor = confirmed.cursor(ctx.profile);
        let verb = cursor.identifier()?;
        let leading_comments = cursor.comments();
        let replacement = match self {
            Self::VacuumFull(_) if verb.text.eq_ignore_ascii_case("VACUUM") => {
                vacuum_edit_options(&mut cursor)?;
                "VACUUM (ANALYZE)"
            }
            Self::ReindexTable(_) | Self::ReindexIndex(_)
                if !ctx.in_transaction && verb.text.eq_ignore_ascii_case("REINDEX") =>
            {
                if matches!(self, Self::ReindexTable(_)) {
                    cursor.keyword("TABLE").then_some(())?;
                    "REINDEX TABLE CONCURRENTLY"
                } else {
                    cursor.keyword("INDEX").then_some(())?;
                    "REINDEX INDEX CONCURRENTLY"
                }
            }
            _ => return None,
        };
        let name = cursor.name()?;
        let accepted = confirmed.accept_restructure(verb.start, cursor.pos(), leading_comments, &mut cursor)?;
        let grammar = ctx.profile.grammar();
        let established = match self {
            Self::ReindexIndex(target) => {
                established_index(grammar, ctx.catalog, name, target.index, target.table, false)
            }
            _ => established_table(grammar, ctx.catalog, name, self.table()),
        };
        established.then(|| accepted.replace(&format!("{replacement} {}", name.text)))
    }
}

/// A malformed list has no reliable target. Both commands permit a bare verb.
fn after_maintenance_options(upper: &[String]) -> Option<usize> {
    if upper.get(1)?.as_str() != "(" {
        return Some(1);
    }
    let mut depth = 1;
    for (pos, token) in upper.iter().enumerate().skip(2) {
        match token.as_str() {
            "(" => depth += 1,
            ")" if depth == 1 => return Some(pos + 1),
            ")" => depth -= 1,
            _ => {}
        }
    }
    None
}

fn vacuum_full_target(upper: &[String]) -> Option<usize> {
    let mut pos = after_maintenance_options(upper)?;
    if pos > 1 {
        let options = &upper[2..pos - 1];
        let mut full = options.split(|token| token == ",").filter(|item| item.first().is_some_and(|key| key == "FULL"));
        // PostgreSQL defaults a bare FULL option to true. A disabled or ambiguous flag
        // does not establish a table rewrite.
        let enabled = match full.next()? {
            [_] => true,
            [_, value] => matches!(value.as_str(), "TRUE" | "ON" | "1"),
            _ => false,
        };
        return (enabled && full.next().is_none()).then_some(pos);
    }
    let mut full = false;
    while let Some(token) = upper.get(pos) {
        match token.as_str() {
            "FULL" => full = true,
            "FREEZE" | "VERBOSE" | "ANALYZE" | "ANALYSE" => {}
            _ => break,
        }
        pos += 1;
    }
    full.then_some(pos)
}

fn vacuum_edit_options(cursor: &mut RewriteCursor<'_>) -> Option<()> {
    let parens = cursor.punctuation('(');
    cursor.keyword("FULL").then_some(())?;
    if !parens || cursor.punctuation(',') {
        let analyze = cursor.keyword("ANALYZE") || cursor.keyword("ANALYSE");
        if parens && !analyze {
            return None;
        }
    }
    if parens {
        cursor.punctuation(')').then_some(())?;
    }
    Some(())
}

fn check_maintenance(ctx: &LintStatementContext<'_>, outcome: &mut SqlLintOutcome) {
    let Some(target) = MaintenanceTarget::resolve(ctx) else { return };
    let table = target.table();
    if !is_large_table(table) || (target.is_reindex() && !supports_concurrent_index(ctx.profile, table)) {
        return;
    }
    let qual = table.qualified();
    let (rule, category) = match &target {
        MaintenanceTarget::VacuumFull(_) => ("vacuum-full", Category::Maintenance),
        MaintenanceTarget::Cluster(_) => ("cluster", Category::Maintenance),
        MaintenanceTarget::ReindexTable(_) | MaintenanceTarget::ReindexIndex(_) => {
            ("blocking-reindex", Category::Indexes)
        }
    };
    let (key, subject) = match &target {
        MaintenanceTarget::ReindexIndex(t) => {
            (t.index.name, subject(SubjectKind::Index, format!("{qual}.{}", t.index.name)))
        }
        _ => (qual.as_str(), subject(SubjectKind::Table, &qual)),
    };
    let Some(mut f) =
        lint_finding(ctx.check_id, rule, LintSubject::Single(key), category, subject, &mut outcome.limitations)
    else {
        return;
    };

    let rows = table_rows(table);
    let bytes = table_bytes(table);
    let size = table_size_label(rows, bytes);
    f.actionability = Actionability::NeedsAttention;
    f.confidence = Confidence::High;
    f.severity = if target.is_reindex() { blocking_ddl_severity(rows, bytes) } else { Severity::High };
    f.impact.score = base_score(f.severity);
    f.impact.set_label(size.clone());
    push_table_metrics(&mut f, rows, bytes);

    let sql = compact_sql(ctx.stmt);
    let (fix, verify) = match &target {
        MaintenanceTarget::VacuumFull(_) => {
            f.title = t!("view.sql_lint.vacuum_full.title", table = table.name, size = &size);
            f.summary = t!("view.sql_lint.vacuum_full.summary", sql = sql, table = &qual, size = size);
            (t!("view.sql_lint.vacuum_full.fix"), t!("view.sql_lint.vacuum_full.verify"))
        }
        MaintenanceTarget::Cluster(_) => {
            f.title = t!("view.sql_lint.cluster.title", table = table.name, size = &size);
            f.summary = t!("view.sql_lint.cluster.summary", sql = sql, table = &qual, size = size);
            (t!("view.sql_lint.cluster.fix"), t!("view.sql_lint.cluster.verify"))
        }
        MaintenanceTarget::ReindexTable(_) => {
            f.title = t!("view.sql_lint.reindex_table.title", table = table.name, size = &size);
            f.summary = t!("view.sql_lint.reindex_table.summary", sql = sql, table = &qual, size = size);
            (t!("view.sql_lint.reindex_table.fix"), t!("view.sql_lint.reindex_table.verify"))
        }
        MaintenanceTarget::ReindexIndex(t) => {
            f.title = t!("view.sql_lint.reindex_index.title", index = t.index.name, table = table.name, size = &size);
            f.summary =
                t!("view.sql_lint.reindex_index.summary", sql = sql, index = t.index.name, table = &qual, size = size);
            (t!("view.sql_lint.reindex_index.fix"), t!("view.sql_lint.reindex_index.verify"))
        }
    };
    f.fix = Some(Fix {
        summary: fix,
        sql: target.edit(ctx).map(culprit_model::SuggestedSql::user_statement),
        cost: target.is_reindex().then(|| t!("view.sql_lint.reindex.cost")),
    });
    f.verify = vec![verify];
    outcome.findings.push(f);
}

/// The changes for which PostgreSQL reads or indexes a whole table while nobody can write to it.
fn check_large_table_changes(scope: &AlterTableRuleContext<'_>, outcome: &mut SqlLintOutcome) {
    if !is_large_table(scope.table) {
        return;
    }
    for clause in scope.clauses {
        check_constraint_additions(scope, clause, outcome);
        check_set_not_null(scope, clause, outcome);
    }
}

fn check_constraint_additions(
    scope: &AlterTableRuleContext<'_>,
    &AlterTableClause { tokens, upper, .. }: &AlterTableClause<'_>,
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
        f.severity = blocking_ddl_severity(rows, bytes);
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
        f.severity = blocking_ddl_severity(rows, bytes);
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
    &AlterTableClause { upper, rewrites_table, .. }: &AlterTableClause<'_>,
    outcome: &mut SqlLintOutcome,
) {
    if rewrites_table || upper.first().map(String::as_str) != Some("ALTER") {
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

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::sql_lint::{LintIndex, LintScript, SqlLintCatalog, SqlLintWorkload, tokenize};
    use culprit_model::finding::{Finding, QueryRef};
    use culprit_model::{CheckId, ServerInfo, SuggestedSql};
    use culprit_postgres_portable::PROFILE;

    struct NoWorkload;

    impl SqlLintWorkload for NoWorkload {
        fn active_queries_touching(&self, _: &str, _: &str, _: Option<&str>) -> Vec<QueryRef> {
            Vec::new()
        }
    }

    fn maintenance(stmt: &str, in_transaction: bool, rows: f64) -> Option<Finding> {
        finding(stmt, in_transaction, rows, check_maintenance)
    }

    fn finding(
        stmt: &str,
        in_transaction: bool,
        rows: f64,
        rule: impl FnOnce(&LintStatementContext<'_>, &mut SqlLintOutcome),
    ) -> Option<Finding> {
        let server = ServerInfo {
            engine: crate::ID,
            product: "PostgreSQL".into(),
            version: "16".into(),
            edition: None,
            cloud: None,
            platform: None,
            database: "shop".into(),
            database_size_bytes: None,
            started_at: None,
            read_only_session: true,
            capabilities: Vec::new(),
            missing: Vec::new(),
        };
        let table = LintTable {
            schema: "public",
            name: "orders",
            rows: Some(rows),
            planner_rows: None,
            total_bytes: None,
            data_bytes: None,
            kind: None,
        };
        let index = LintIndex {
            schema: table.schema,
            table: table.name,
            name: "orders_pkey",
            columns: &[],
            is_disabled: false,
        };
        let catalog = SqlLintCatalog { server: &server, tables: vec![table], indexes: vec![index], columns: &[] };
        let script = LintScript::parse(stmt, PROFILE.grammar()).unwrap();
        let tokens = tokenize(stmt, PROFILE.grammar()).unwrap();
        let upper = tokens.iter().map(|t| t.to_ascii_uppercase()).collect::<Vec<_>>();
        let ctx = LintStatementContext {
            check_id: &CheckId::parse("sql-lint").unwrap(),
            catalog: &catalog,
            profile: &PROFILE,
            contribution: &CONTRIBUTION,
            workload: &NoWorkload,
            statements: &[],
            script_tokens: &[],
            script_state: &std::cell::OnceCell::new(),
            in_transaction,
            stmt,
            tokens: &tokens,
            upper: &upper,
            confirmed: script.confirmations().unwrap().next().unwrap(),
            statement_first: 0,
        };
        let mut outcome = SqlLintOutcome::default();
        rule(&ctx, &mut outcome);
        assert!(outcome.limitations.is_empty());
        assert!(outcome.findings.len() <= 1);
        outcome.findings.pop()
    }

    #[test]
    fn validating_not_null_warns_once_unless_the_shared_rule_already_reports_a_rewrite() {
        let run = |rewrites_table| {
            let sql = "ALTER TABLE orders ALTER COLUMN customer_id SET NOT NULL";
            finding(sql, false, HIGH_TABLE_ROWS, |statement, outcome| {
                let clause =
                    AlterTableClause { tokens: &statement.tokens[3..], upper: &statement.upper[3..], rewrites_table };
                let scope = AlterTableRuleContext {
                    statement,
                    table: &statement.catalog.tables[0],
                    table_token: &statement.tokens[2],
                    clauses: &[clause],
                    before_count: 0,
                };
                check_large_table_changes(&scope, outcome);
            })
        };
        assert_eq!(run(false).unwrap().facts.cause, Some(FindingCause::ConstraintValidation));
        assert!(run(true).is_none());
    }

    #[test]
    fn only_enabled_full_options_establish_a_vacuum_rewrite() {
        for option in ["FULL false", "FULL OFF", "FULL 0", "VERBOSE, FULL FALSE", "FULL, FULL OFF", "FULL maybe"] {
            let stmt = format!("VACUUM ({option}) orders");
            assert!(maintenance(&stmt, false, HIGH_TABLE_ROWS).is_none(), "{stmt}");
        }
        for option in ["FULL TRUE", "FULL on", "FULL 1", "ANALYZE false, FULL"] {
            let stmt = format!("VACUUM ({option}) orders");
            let finding = maintenance(&stmt, false, HIGH_TABLE_ROWS).unwrap();
            assert!(finding.fix.unwrap().sql.is_none(), "{stmt}");
        }
    }

    #[test]
    fn maintenance_can_warn_without_discarding_options_in_a_rewrite() {
        for stmt in ["VACUUM FREEZE FULL orders", "VACUUM (FULL, VERBOSE) orders", "CLUSTER VERBOSE orders"] {
            let finding = maintenance(stmt, false, 150_000.0).unwrap();
            assert_eq!(finding.severity, Severity::High);
            assert!(finding.fix.unwrap().sql.is_none(), "{stmt}");
        }
        let vacuum = maintenance("VACUUM (FULL, ANALYSE) orders", false, 150_000.0).unwrap();
        assert_eq!(vacuum.fix.unwrap().sql, Some(SuggestedSql::user_statement("VACUUM (ANALYZE) orders;")));
        assert!(maintenance("VACUUM (ANALYZE) orders", false, HIGH_TABLE_ROWS).is_none());
        assert!(maintenance("VACUUM FULL orders", false, 10.0).is_none());
    }

    #[test]
    fn reindex_uses_the_index_owner_for_impact_and_requires_a_safe_concurrent_edit() {
        let stmt = "REINDEX INDEX orders_pkey";
        let medium = maintenance(stmt, false, 150_000.0).unwrap();
        assert_eq!(medium.id.to_string(), "sql-lint:blocking-reindex:orders_pkey");
        assert_eq!(medium.subject.name, "public.orders.orders_pkey");
        assert_eq!(medium.severity, Severity::Medium);
        assert_eq!(
            medium.fix.unwrap().sql,
            Some(SuggestedSql::user_statement("REINDEX INDEX CONCURRENTLY orders_pkey;"))
        );
        let high = maintenance(stmt, true, HIGH_TABLE_ROWS).unwrap();
        assert_eq!(high.severity, Severity::High);
        assert!(high.fix.unwrap().sql.is_none());
        let verbose = maintenance("REINDEX (VERBOSE) TABLE orders", false, HIGH_TABLE_ROWS).unwrap();
        assert_eq!(verbose.id.to_string(), "sql-lint:blocking-reindex:public.orders");
        assert!(verbose.fix.unwrap().sql.is_none());
        assert!(maintenance("REINDEX TABLE CONCURRENTLY orders", false, HIGH_TABLE_ROWS).is_none());
        assert!(maintenance(stmt, false, 10.0).is_none());
    }
}

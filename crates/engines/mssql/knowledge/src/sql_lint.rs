//! SQL Server and Azure SQL DDL lint rules, syntax facts, and wording.

use culprit_check_kit::index_findings::{subject, supports_online_index_in};
use culprit_check_kit::severity_score as base_score;
use culprit_check_kit::sql_lint::{
    GB, HIGH_TABLE_ROWS, LintStatementContext, LintSubject, SqlLintContribution, SqlLintOutcome, compact_sql,
    established_table, find_table, is_large_table, lint_finding, push_table_metrics, table_bytes, table_rows,
    table_size_label,
};
use culprit_model::finding::{Actionability, Category, Confidence, SubjectKind};
use culprit_model::{Fix, Severity, t};

pub static CONTRIBUTION: SqlLintContribution = SqlLintContribution {
    auto_generated_column_keywords: &[],
    volatile_default_functions: &["NEWID", "NEWSEQUENTIALID", "RAND"],
    type_aliases: &[],
    type_spec_aliases: &[("national character varying", "nvarchar")],
    non_column_add_keywords: &[],
    alter_add_index_modifiers: &[],
    alter_add_index_keywords: &[],
    column_type_terminators: &[],
    transaction_begin_keywords: &["TRAN", "DISTRIBUTED"],
    supports_bare_column_type_alter: true,
    supports_modify_change_column: false,
    fk_trailing_keywords: &[],
    forbids_online_index_in_transaction: false,
    fix_refreshes_statistics: None,
    statement_rules: &[check_create_index],
    alter_table_rules: &[],
};

fn has_online_on_option(upper: &[String]) -> bool {
    upper.windows(3).any(|w| w == ["ONLINE", "=", "ON"])
}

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
    if !is_large_table(table)
        || !supports_online_index_in(ctx.catalog.server, ctx.profile)
        || has_online_on_option(ctx.upper)
    {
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
        if !cursor.keyword("CLUSTERED") {
            cursor.keyword("NONCLUSTERED");
        }
        cursor.keyword("INDEX").then_some(())?;
        cursor.identifier_name()?;
        cursor.keyword("ON").then_some(())?;
        let name = cursor.name()?;
        cursor.keys(true)?;
        let end = cursor.pos();
        let edit = confirmed.accept_in_place(verb.start, end, &mut cursor)?;
        established_table(grammar, ctx.catalog, name, table).then(|| edit.append(" WITH (ONLINE = ON)"))
    });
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
    f.title = t!("view.sql_lint.create_index.mssql.title", table = table.name, size = &size);
    f.summary = t!("view.sql_lint.create_index.mssql.summary", sql = compact_sql(ctx.stmt), table = &qual, size = size);
    f.fix = Some(Fix {
        summary: t!("view.sql_lint.create_index.mssql.fix"),
        sql: fix_sql.map(culprit_model::SuggestedSql::user_statement),
        cost: Some(t!("view.sql_lint.create_index.mssql.cost")),
    });
    f.verify = vec![t!("view.sql_lint.create_index.verify")];
    push_table_metrics(&mut f, rows, bytes);
    outcome.findings.push(f);
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::sql_lint::{
        LARGE_TABLE_ROWS, LintScript, LintTable, SqlLintCatalog, SqlLintWorkload, tokenize,
    };
    use culprit_model::{CheckId, ServerInfo, finding::QueryRef};
    use culprit_mssql_portable::PROFILE;

    struct NoWorkload;

    impl SqlLintWorkload for NoWorkload {
        fn active_queries_touching(&self, _: &str, _: &str, _: Option<&str>) -> Vec<QueryRef> {
            Vec::new()
        }
    }

    /// Whether this script is said to block a table of so many rows on a server of this edition.
    fn blocks(edition: &str, rows: f64, stmt: &str) -> bool {
        let server = ServerInfo {
            engine: crate::ID,
            product: "Microsoft SQL Server".into(),
            version: "16".into(),
            edition: Some(edition.into()),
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
            schema: "dbo",
            name: "orders",
            rows: Some(rows),
            planner_rows: None,
            total_bytes: None,
            data_bytes: None,
            kind: None,
        };
        let catalog = SqlLintCatalog { server: &server, tables: vec![table], indexes: Vec::new(), columns: &[] };
        let script = LintScript::parse(stmt, PROFILE.grammar()).unwrap();
        let tokens = tokenize(stmt, PROFILE.grammar()).unwrap();
        let upper = tokens.iter().map(|token| token.to_ascii_uppercase()).collect::<Vec<_>>();
        let ctx = LintStatementContext {
            check_id: &CheckId::parse("sql-lint").unwrap(),
            catalog: &catalog,
            profile: &PROFILE,
            contribution: &CONTRIBUTION,
            workload: &NoWorkload,
            statements: &[],
            script_tokens: &[],
            script_state: &std::cell::OnceCell::new(),
            in_transaction: false,
            stmt,
            tokens: &tokens,
            upper: &upper,
            confirmed: script.confirmations().unwrap().next().unwrap(),
            statement_first: 0,
        };
        let mut outcome = SqlLintOutcome::default();
        check_create_index(&ctx, &mut outcome);
        !outcome.findings.is_empty()
    }

    #[test]
    fn only_an_offline_index_on_a_large_table_that_could_be_built_online_is_reported() {
        let offline = "CREATE INDEX ix_orders_status ON dbo.orders (status)";
        assert!(blocks("Enterprise Edition", LARGE_TABLE_ROWS, offline));
        assert!(!blocks("Enterprise Edition", LARGE_TABLE_ROWS - 1.0, offline));
        assert!(!blocks("Standard Edition", LARGE_TABLE_ROWS, offline), "this edition has no online build");
        assert!(!blocks("Enterprise Edition", LARGE_TABLE_ROWS, &format!("{offline} WITH (ONLINE = ON)")));
        assert!(blocks("Enterprise Edition", LARGE_TABLE_ROWS, &format!("{offline} WITH (ONLINE = OFF)")));
    }
}

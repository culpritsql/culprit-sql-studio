//! PostgreSQL maintenance recommendations keep object names separate from their surrounding syntax.

use culprit_model::{AdviceFragment, AdviceIdentifierQuote, AdviceSql, SuggestedSql, catalog::TableStat};
use culprit_postgres_portable::{PROFILE, advice_fragments as sql};

fn table_statement(table: &TableStat, head: AdviceFragment, tail: AdviceFragment) -> AdviceSql {
    let mut statement = AdviceSql::builder();
    statement
        .fragment(head)
        .qualified_object(&[&table.schema, &table.name], &sql::ADVICE_SYNTAX, AdviceIdentifierQuote::Engine)
        .fragment(tail);
    statement.build()
}

fn alter(table: &TableStat, action: AdviceFragment) -> AdviceSql {
    table_statement(table, sql::family::CHECK_ALTER_TABLE, action)
}

pub(crate) fn alter_table(table: &TableStat, action: AdviceFragment) -> SuggestedSql {
    SuggestedSql::advice(alter(table, action))
}

/// A vacuum threshold diagnoses no problem with the independent autoanalyze setting.
pub(crate) fn lower_vacuum_scale<'a>(tables: impl IntoIterator<Item = &'a TableStat>) -> Option<SuggestedSql> {
    let changes = tables.into_iter().map(|table| alter(table, sql::AUTOVACUUM_SCALE));
    AdviceSql::join(changes, sql::family::NEWLINE).map(SuggestedSql::advice)
}

pub(crate) fn freeze(table: Option<&TableStat>) -> SuggestedSql {
    match table {
        Some(table) => SuggestedSql::advice(table_statement(table, sql::VACUUM_FREEZE, sql::family::SEMICOLON)),
        None => SuggestedSql::from_fragment(sql::VACUUM_FREEZE_ALL),
    }
}

pub(crate) fn vacuum(table: &TableStat, options: Option<AdviceFragment>) -> SuggestedSql {
    let vacuum = table_statement(table, sql::VACUUM_ANALYZE, sql::family::SEMICOLON);
    let statements = match options {
        Some(options) => vacuum.concat(AdviceSql::from_fragment(sql::family::NEWLINE)).concat(alter(table, options)),
        None => vacuum,
    };
    SuggestedSql::advice(statements)
}

pub(crate) fn measure_heap(table: &TableStat) -> Option<SuggestedSql> {
    // pgstattuple resolves a regclass from a literal. Quote the identifiers before escaping the outer literal.
    let target = PROFILE.dialect().qualified(&[&table.schema, &table.name]).ok()?;
    let mut statement = AdviceSql::builder();
    statement
        .fragment(sql::PGSTATTUPLE)
        .schema_object(target, AdviceIdentifierQuote::StringLiteral)
        .push_advice(table_statement(table, sql::REWRITE_OFFLINE, sql::family::SEMICOLON));
    Some(SuggestedSql::advice(statement.build()))
}

pub(crate) fn brin(table: &TableStat, index: &str, column: &str) -> SuggestedSql {
    use AdviceIdentifierQuote::Engine;
    let mut statement = AdviceSql::builder();
    statement
        .fragment(sql::BRIN_CREATE)
        .schema_object(index, Engine)
        .push_advice(table_statement(table, sql::BRIN_ON, sql::BRIN_USING))
        .schema_object(column, Engine)
        .fragment(sql::CLOSE_PAREN_SEMI);
    SuggestedSql::advice(statement.build())
}

pub(crate) fn convert_json(schema: &str, table: &str, column: &str) -> SuggestedSql {
    use AdviceIdentifierQuote::Engine;
    let mut statement = AdviceSql::builder();
    statement
        .fragment(sql::family::CHECK_ALTER_TABLE)
        .qualified_object(&[schema, table], &sql::ADVICE_SYNTAX, Engine)
        .fragment(sql::ALTER_COLUMN)
        .schema_object(column, Engine)
        .fragment(sql::TO_JSONB)
        .schema_object(column, Engine)
        .fragment(sql::CAST_JSONB);
    SuggestedSql::advice(statement.build())
}

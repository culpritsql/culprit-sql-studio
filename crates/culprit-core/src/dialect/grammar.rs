//! Identifier quoting and SQL grammar shared by plan and catalog consumers.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::model::Engine;

/// The SQL grammar a server speaks, independently of its storage engine and measurements.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum SqlSyntax {
    Clickhouse,
    Mssql,
    Postgres,
    Mysql,
    Sqlite,
}
impl SqlSyntax {
    pub(crate) fn folds_bare_predicate_identifiers(self, qualified: bool) -> bool {
        match self {
            // PostgreSQL folds unquoted names. SQLite compares names case-insensitively.
            Self::Postgres | Self::Sqlite => true,
            // MySQL column names are case-insensitive, but database and table qualifiers depend on server settings.
            Self::Mysql => !qualified,
            // SQL Server follows the catalog collation. ClickHouse resolves identifiers by their spelling.
            Self::Mssql | Self::Clickhouse => false,
        }
    }

    pub(crate) fn dollar_quoted_strings(self) -> bool {
        matches!(self, Self::Postgres | Self::Clickhouse)
    }

    pub(crate) fn setting_literal(self, value: &str) -> Option<String> {
        if self == Self::Postgres && value.contains('\0') {
            return None;
        }
        if is_unsigned_decimal(value) {
            return Some(value.to_owned());
        }
        if self == Self::Mysql && value.contains(['\\', '\0', '\u{1a}']) {
            // Hex text is independent of NO_BACKSLASH_ESCAPES and survives client NUL/EOF handling.
            let hex: String = value.bytes().map(|b| format!("{b:02x}")).collect();
            return Some(format!("_utf8mb4 X'{hex}'"));
        }
        let quoted = value.replace('\'', "''");
        Some(match self {
            // E strings have the same meaning with either standard_conforming_strings setting.
            Self::Postgres if value.contains('\\') => format!("E'{}'", quoted.replace('\\', "\\\\")),
            Self::Clickhouse => format!("'{}'", quoted.replace('\\', "\\\\")),
            Self::Mssql if !value.is_ascii() => format!("N'{quoted}'"),
            Self::Mssql | Self::Sqlite | Self::Postgres | Self::Mysql => format!("'{quoted}'"),
        })
    }
}

fn is_unsigned_decimal(value: &str) -> bool {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    !(whole.is_empty() && fraction.is_empty()) && whole.bytes().chain(fraction.bytes()).all(|c| c.is_ascii_digit())
}

/// Whether an index can be built while the table stays writable, as far as the caller knows. SQL Server needs an
/// edition that has it; the other engines always can.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Online {
    Yes,
    No,
    /// The edition isn't known (a plan seen without its server): say how, don't assume.
    Unknown,
}

/// An index to suggest. `target` is the table name as it should appear in SQL. Catalog
/// callers qualify it with [`Dialect::qualified`]. Lint callers supply the original target token.
/// `name` is rendered by the dialect. Catalog keys can carry a trailing " DESC", as `IndexStat::columns` writes it.
pub struct NewIndex<'a> {
    pub target: &'a str,
    pub unique: bool,
    pub name: &'a str,
    pub keys: &'a [String],
    pub include: &'a [String],
    /// The rows it keeps (a filtered or partial index), written as the engine keeps filters.
    pub filter: Option<&'a str>,
    pub online: Online,
}

/// Index keys from catalog statistics or from the original DDL.
#[derive(Clone, Copy)]
pub enum IndexKeys<'a> {
    Catalog,
    Statement { keys: &'a [&'a str], table_schema: &'a str },
}

pub trait Dialect: Send + Sync {
    /// A name quoted for a script, with its closing delimiter doubled so a name can never end the quoting early.
    fn quote(&self, ident: &str) -> String;

    /// Names joined with dots, each quoted: `[dbo].[orders]`, `public.orders`.
    fn qualified(&self, parts: &[&str]) -> String {
        parts.iter().map(|p| self.quote(p)).collect::<Vec<_>>().join(".")
    }

    /// `CREATE INDEX`, built without blocking writes where the engine (and, for SQL Server, the edition) can; `None`
    /// when the engine does not build conventional secondary B-tree indexes via `CREATE INDEX` (e.g. ClickHouse).
    fn create_index(&self, index: &NewIndex) -> Option<String> {
        self.create_index_with_keys(index, IndexKeys::Catalog)
    }

    /// Build an index using the selected source's column spelling.
    fn create_index_with_keys(&self, _index: &NewIndex, _keys: IndexKeys<'_>) -> Option<String> {
        None
    }

    /// `DROP INDEX`, without blocking where the engine can.
    fn drop_index(&self, schema: &str, table: &str, index: &str) -> String;

    /// Rewrite a table-local drop using exactly the table and index tokens from the statement.
    fn drop_index_from_tokens(&self, _table: &str, _index: &str) -> Option<String> {
        None
    }

    /// Recompute a table's optimizer statistics, with the engine's defaults (`target` already qualified); `None` when
    /// the engine has no table-level statistics refresh statement.
    fn refresh_statistics(&self, target: &str) -> Option<String>;

    /// End another session (rolling its transaction back), by the id the engine shows for it; `None` when the engine
    /// has no sessions to end or the target session id lacks required node/generation qualification.
    fn end_session(&self, session: &str) -> Option<String>;
}

/// Quote an identifier strictly (always delimited), matching catalog-exact DDL and preview quoting.
pub fn quote_strict(engine: Engine, name: &str) -> String {
    match engine.sql_syntax() {
        SqlSyntax::Mssql => format!("[{}]", name.replace(']', "]]")),
        SqlSyntax::Clickhouse => format!("`{}`", name.replace('\\', "\\\\").replace('`', "\\`")),
        SqlSyntax::Mysql => format!("`{}`", name.replace('`', "``")),
        SqlSyntax::Postgres | SqlSyntax::Sqlite => format!("\"{}\"", name.replace('"', "\"\"")),
    }
}

#[cfg(feature = "telemetry")]
pub(crate) fn strip_asc_desc(column: &str) -> (&str, bool) {
    let trimmed = column.trim_end();
    if let Some(prefix) = trimmed.strip_suffix(" DESC").or_else(|| trimmed.strip_suffix(" desc")).or_else(|| {
        let upper = trimmed.to_ascii_uppercase();
        upper.ends_with(" DESC").then(|| &trimmed[..trimmed.len() - 5])
    }) {
        (prefix.trim_end(), true)
    } else if let Some(prefix) = trimmed.strip_suffix(" ASC").or_else(|| trimmed.strip_suffix(" asc")).or_else(|| {
        let upper = trimmed.to_ascii_uppercase();
        upper.ends_with(" ASC").then(|| &trimmed[..trimmed.len() - 4])
    }) {
        (prefix.trim_end(), false)
    } else {
        (trimmed, false)
    }
}

pub fn strip_direction(column: &str) -> &str {
    column.strip_suffix(" DESC").unwrap_or(column)
}

/// The included columns that aren't keys already, quoted.
pub(crate) fn included(d: &dyn Dialect, index: &NewIndex) -> Vec<String> {
    index.include.iter().filter(|c| !index.keys.iter().any(|k| k.eq_ignore_ascii_case(c))).map(|c| d.quote(c)).collect()
}

impl IndexKeys<'_> {
    pub(crate) fn render(self, dialect: &dyn Dialect, index: &NewIndex, force_order: bool) -> String {
        let asc = if force_order { " ASC" } else { "" };
        match self {
            Self::Catalog => index
                .keys
                .iter()
                .map(|key| {
                    let name = strip_direction(key);
                    let descending =
                        if force_order { key.to_ascii_uppercase().ends_with(" DESC") } else { name.len() != key.len() };
                    let direction = if descending { " DESC" } else { asc };
                    format!("{}{direction}", dialect.quote(name))
                })
                .collect::<Vec<_>>(),
            Self::Statement { keys, .. } => keys.iter().map(|token| format!("{token}{asc}")).collect(),
        }
        .join(", ")
    }
}

pub(crate) fn unique(index: &NewIndex) -> &'static str {
    if index.unique { "UNIQUE " } else { "" }
}

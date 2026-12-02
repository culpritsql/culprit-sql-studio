use crate::sql::{quoted_end, unquote_identifier};
use crate::{Engine, SqlSyntax};

/// A statement's identifier component, ready to compare with catalog spelling.
pub struct CatalogIdentifier {
    spelling: String,
    case_can_be_ambiguous: bool,
}

impl CatalogIdentifier {
    /// Match candidates broadly only where server settings can change name resolution.
    pub fn could_name(&self, catalog: &str) -> bool {
        self.is_exact(catalog)
            || (self.case_can_be_ambiguous
                && self.spelling.chars().flat_map(char::to_uppercase).eq(catalog.chars().flat_map(char::to_uppercase)))
    }

    pub fn is_exact(&self, catalog: &str) -> bool {
        self.spelling == catalog
    }
}

impl Engine {
    /// One complete identifier token at this position, with the original delimiters.
    /// Keyword classification is left to the grammar that owns the token.
    pub fn statement_identifier_prefix(self, sql: &str) -> Option<&str> {
        let syntax = self.sql_syntax();
        if let Some(close) = identifier_delimiter(syntax, sql) {
            let end = quoted_end(sql.as_bytes(), 0, close, syntax == SqlSyntax::Clickhouse).ok()?;
            let token = &sql[..end];
            return (end > 2 && !token.contains('\0') && (syntax != SqlSyntax::Clickhouse || !token.contains('\\')))
                .then_some(token);
        }
        statement_word(syntax, sql).filter(|token| bare_identifier(token) && !token.chars().any(crate::sql::invisible))
    }

    /// Parse a statement's qualified name for catalog lookup. Keep delimiter boundaries and
    /// fold only bare PostgreSQL-family identifiers. Other grammars require exact spelling.
    /// Case-only ambiguity is rejected when a server may allow case-insensitive lookup.
    pub fn catalog_identifier_parts(self, mut sql: &str) -> Option<Vec<CatalogIdentifier>> {
        let syntax = self.sql_syntax();
        let mut parts = Vec::new();
        loop {
            let end = identifier_token_end(syntax, sql)?;
            let token = &sql[..end];
            let tail = &sql[end..];
            let spelling = if identifier_delimiter(syntax, token).is_some() {
                // The linter does not decode ClickHouse's backslash escapes.
                if syntax == SqlSyntax::Clickhouse && token.contains('\\') {
                    return None;
                }
                unquote_identifier(token)
            } else if !bare_identifier(token) || self.spec().is_reserved_identifier(token) {
                return None;
            } else if syntax == SqlSyntax::Postgres {
                token.to_ascii_lowercase()
            } else {
                token.to_owned()
            };
            if spelling.is_empty() || spelling.contains('\0') {
                return None;
            }
            let case_can_be_ambiguous = matches!(syntax, SqlSyntax::Mssql | SqlSyntax::Mysql | SqlSyntax::Sqlite);
            parts.push(CatalogIdentifier { spelling, case_can_be_ambiguous });
            if tail.is_empty() {
                return Some(parts);
            }
            sql = tail.strip_prefix('.')?;
        }
    }
}

/// The end of the first component, including any compact identifier delimiters.
pub(crate) fn identifier_token_end(syntax: SqlSyntax, sql: &str) -> Option<usize> {
    match identifier_delimiter(syntax, sql) {
        Some(close) => quoted_end(sql.as_bytes(), 0, close, syntax == SqlSyntax::Clickhouse).ok(),
        None => Some(sql.find('.').unwrap_or(sql.len())),
    }
}

fn identifier_delimiter(syntax: SqlSyntax, sql: &str) -> Option<u8> {
    match (syntax, sql.as_bytes().first()?) {
        (SqlSyntax::Mysql | SqlSyntax::Clickhouse | SqlSyntax::Sqlite, b'`') => Some(b'`'),
        (SqlSyntax::Mssql | SqlSyntax::Sqlite, b'[') => Some(b']'),
        // On SQL Server and MySQL a double-quoted word can be a string. Only the
        // engine's unambiguous delimiters establish identity on those servers.
        (SqlSyntax::Postgres | SqlSyntax::Sqlite | SqlSyntax::Clickhouse, b'"') => Some(b'"'),
        _ => None,
    }
}

fn bare_identifier(token: &str) -> bool {
    let mut chars = token.chars();
    let starts_name = |ch: char| ch.is_ascii_alphabetic() || ch == '_' || (!ch.is_ascii() && !ch.is_whitespace());
    chars.next().is_some_and(starts_name) && chars.all(|ch| starts_name(ch) || ch.is_ascii_digit() || ch == '$')
}

fn statement_word(syntax: SqlSyntax, text: &str) -> Option<&str> {
    let postgres = syntax == SqlSyntax::Postgres;
    let bytes = text.as_bytes();
    let first = *bytes.first()?;
    if !(first.is_ascii_alphabetic() || first == b'_' || first >= 0x80 || (!postgres && first == b'@')) {
        return None;
    }
    let end = bytes
        .iter()
        .position(|&b| {
            !(b.is_ascii_alphanumeric()
                || matches!(b, b'_' | b'$')
                || b >= 0x80
                || (!postgres && matches!(b, b'@' | b'#')))
        })
        .unwrap_or(bytes.len());
    Some(&text[..end])
}

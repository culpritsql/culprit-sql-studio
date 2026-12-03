use crate::Engine;
use crate::sql::{quoted_end, unquote_identifier};

use super::{GrammarProfile, HashLineComment};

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
        statement_identifier_prefix_for_grammar(self.grammar(), sql)
    }

    /// Parse a statement's qualified name for catalog lookup. Keep delimiter boundaries and
    /// fold only bare PostgreSQL-family identifiers. Other grammars require exact spelling.
    /// Case-only ambiguity is rejected when a server may allow case-insensitive lookup.
    pub fn catalog_identifier_parts(self, sql: &str) -> Option<Vec<CatalogIdentifier>> {
        catalog_identifier_parts_for_grammar(self.grammar(), sql)
    }
}

/// One complete identifier token at this position, with the original delimiters.
pub fn statement_identifier_prefix_for_grammar<'a>(grammar: &GrammarProfile, sql: &'a str) -> Option<&'a str> {
    if let Some(close) = identifier_delimiter(grammar, sql) {
        let end = quoted_end(sql.as_bytes(), 0, close, identifier_escapes(grammar, close)).ok()?;
        let token = &sql[..end];
        return (end > 2
            && !token.contains('\0')
            && (!grammar.reject_identifier_backslashes_for_catalog_lookup || !token.contains('\\')))
        .then_some(token);
    }
    statement_word(grammar, sql).filter(|token| {
        let tail = &sql[token.len()..];
        // A malformed hash is not a delimiter we can use for exact catalog evidence.
        let invalid_hash = grammar.hash_line_comment == HashLineComment::SpaceOrBang
            && tail.starts_with('#')
            && grammar.line_comment(tail, grammar.read_dash_comment).is_none();
        !invalid_hash && bare_identifier(token) && !token.chars().any(crate::sql::invisible)
    })
}

/// Parse a statement's qualified name for exact catalog lookup in the supplied grammar.
pub fn catalog_identifier_parts_for_grammar(grammar: &GrammarProfile, mut sql: &str) -> Option<Vec<CatalogIdentifier>> {
    let mut parts = Vec::new();
    loop {
        let end = identifier_token_end_for_grammar(grammar, sql)?;
        let token = &sql[..end];
        let tail = &sql[end..];
        let spelling = if identifier_delimiter(grammar, token).is_some() {
            // The linter does not decode ClickHouse's backslash escapes.
            if grammar.reject_identifier_backslashes_for_catalog_lookup && token.contains('\\') {
                return None;
            }
            unquote_identifier(token)
        } else if !bare_identifier(token) || grammar.is_reserved_identifier(token) {
            return None;
        } else if grammar.lowercase_bare_catalog_identifiers {
            token.to_ascii_lowercase()
        } else {
            token.to_owned()
        };
        if spelling.is_empty() || spelling.contains('\0') {
            return None;
        }
        let case_can_be_ambiguous = grammar.catalog_identifier_case_may_be_ambiguous;
        parts.push(CatalogIdentifier { spelling, case_can_be_ambiguous });
        if tail.is_empty() {
            return Some(parts);
        }
        sql = tail.strip_prefix('.')?;
    }
}

/// The end of the first component, including any compact identifier delimiters.
pub(crate) fn identifier_token_end_for_grammar(grammar: &GrammarProfile, sql: &str) -> Option<usize> {
    if grammar.starts_unicode_quote(sql) {
        return None;
    }
    match identifier_delimiter(grammar, sql) {
        Some(close) => quoted_end(sql.as_bytes(), 0, close, identifier_escapes(grammar, close)).ok(),
        None => Some(sql.find('.').unwrap_or(sql.len())),
    }
}

fn identifier_delimiter(grammar: &GrammarProfile, sql: &str) -> Option<u8> {
    match sql.as_bytes().first()? {
        b'`' if grammar.accept_backtick_identifiers => Some(b'`'),
        b'[' if grammar.accept_bracket_identifiers => Some(b']'),
        // A delimiter establishes identity only where the grammar unambiguously treats it as an identifier.
        b'"' if grammar.unambiguous_double_quoted_identifiers => Some(b'"'),
        _ => None,
    }
}

fn identifier_escapes(grammar: &GrammarProfile, close: u8) -> bool {
    match close {
        b'`' => grammar.backtick_identifier_backslash_escapes,
        b'"' => grammar.double_quoted_identifier_backslash_escapes,
        _ => false,
    }
}

fn bare_identifier(token: &str) -> bool {
    let mut chars = token.chars();
    let starts_name = |ch: char| ch.is_ascii_alphabetic() || ch == '_' || (!ch.is_ascii() && !ch.is_whitespace());
    chars.next().is_some_and(starts_name) && chars.all(|ch| starts_name(ch) || ch.is_ascii_digit() || ch == '$')
}

fn statement_word<'a>(grammar: &GrammarProfile, text: &'a str) -> Option<&'a str> {
    let bytes = text.as_bytes();
    let first = *bytes.first()?;
    if !(first.is_ascii_alphabetic() || first == b'_' || first >= 0x80) {
        return None;
    }
    if grammar.starts_unicode_quote(text) {
        return None;
    }
    let end = bytes
        .iter()
        .enumerate()
        .position(|(i, &b)| {
            (b >= 0x80 && text.is_char_boundary(i) && grammar.starts_unicode_quote(&text[i..]))
                || (b == b'#' && grammar.hash_line_comment.ends_word())
                || !(b.is_ascii_alphanumeric()
                    || matches!(b, b'_' | b'$')
                    || b >= 0x80
                    || grammar.statement_word_extra_continue.contains(&b))
        })
        .unwrap_or(bytes.len());
    Some(&text[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_identifier_prefix_matches_legacy_entry() {
        for engine in Engine::ALL {
            for sql in [
                "orders#batch,",
                "orders@batch,",
                "orders# note",
                "“sample”",
                r#""a\"b""#,
                "Store.Orders",
                "[order]]items]",
                "select",
            ] {
                assert_eq!(
                    statement_identifier_prefix_for_grammar(engine.grammar(), sql),
                    engine.statement_identifier_prefix(sql),
                    "{engine:?}: {sql:?}",
                );
            }
        }
    }

    #[test]
    fn catalog_identifier_parts_matches_legacy_entry() {
        let spelling = |parts: Option<Vec<CatalogIdentifier>>| {
            parts.map(|parts| parts.into_iter().map(|p| (p.spelling, p.case_can_be_ambiguous)).collect::<Vec<_>>())
        };
        for engine in Engine::ALL {
            for sql in [
                "Store.Orders",
                "Ärenden",
                r#"shop."a.b""c""#,
                "shop.`a.b``c`",
                "shop.[a.b]]c]",
                "select",
                r#"public."orders"#,
                r#"public."orders"tail"#,
                "shop.“sample”",
                "shop.orders.",
            ] {
                assert_eq!(
                    spelling(catalog_identifier_parts_for_grammar(engine.grammar(), sql)),
                    spelling(engine.catalog_identifier_parts(sql)),
                    "{engine:?}: {sql:?}",
                );
            }
        }
    }
}

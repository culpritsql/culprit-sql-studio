//! Grammar-scoped relation inspection for plan codecs and SQL consumers.

mod monitoring;

use crate::GrammarProfile;

use super::lexer::{Token, lex_for_grammar, readings_for_grammar};

/// Words that end a table reference or can't be one.
const NOT_NAMES: &[&str] = &[
    "as",
    "cross",
    "except",
    "fetch",
    "for",
    "full",
    "group",
    "having",
    "inner",
    "intersect",
    "join",
    "lateral",
    "left",
    "limit",
    "natural",
    "offset",
    "on",
    "only",
    "option",
    "order",
    "outer",
    "partition",
    "returning",
    "right",
    "select",
    "set",
    "straight_join",
    "tablesample",
    "union",
    "using",
    "values",
    "when",
    "where",
    "window",
    "with",
];

pub(super) fn bare_relation_name(word: &str) -> bool {
    !word.starts_with('@') && !NOT_NAMES.iter().any(|keyword| word.eq_ignore_ascii_case(keyword))
}

/// A name whose token body is already its spelling. Inspection has no escape decoder.
pub fn identifier_without_escapes<'a>(token: &Token<'a>, grammar: &GrammarProfile) -> Option<&'a str> {
    match token {
        Token::Word(name) => Some(name),
        Token::Quoted(name, close) => {
            let backslash_escapes = match *close {
                b'"' => grammar.double_quoted_identifier_backslash_escapes,
                b'`' => grammar.backtick_identifier_backslash_escapes,
                _ => false,
            };
            let has_backslash_escape = backslash_escapes && name.contains('\\');
            let has_doubled_delimiter = name.as_bytes().windows(2).any(|pair| pair == [*close, *close]);
            (!has_backslash_escape && !has_doubled_delimiter).then_some(*name)
        }
        _ => None,
    }
}

pub fn tables_in_for_grammar(text: &str, grammar: &GrammarProfile) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for reference in table_refs_for_grammar(text, grammar) {
        let name = reference.label();
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Aliases and their decoded relation names under the supplied grammar.
pub fn table_aliases_for_grammar(text: &str, grammar: &GrammarProfile) -> Vec<(String, String)> {
    aliases(table_refs_for_grammar(text, grammar))
}

/// Resolve aliases from the same lexical reading used to qualify the statement's operands.
pub fn table_aliases_for_reading(tokens: &[Token<'_>], grammar: &GrammarProfile) -> Vec<(String, String)> {
    aliases(table_refs_for_reading(tokens, grammar))
}

/// Retain the component boundary until the caller chooses how to use the name.
pub(crate) struct TableReference<'a> {
    pub schema: Option<&'a str>,
    pub name: &'a str,
    alias: Option<&'a str>,
}

impl TableReference<'_> {
    fn label(&self) -> String {
        match self.schema {
            Some(schema) => format!("{schema}.{}", self.name).to_ascii_lowercase(),
            None => self.name.to_ascii_lowercase(),
        }
    }
}

fn aliases(refs: Vec<TableReference<'_>>) -> Vec<(String, String)> {
    refs.into_iter().filter_map(|row| Some((row.alias?.to_ascii_lowercase(), row.label()))).collect()
}

pub(crate) fn table_refs_for_grammar<'a>(text: &'a str, grammar: &GrammarProfile) -> Vec<TableReference<'a>> {
    let Some(tokens) = grammar.modes.iter().find_map(|m| lex_for_grammar(text, grammar, *m).ok()) else {
        return Vec::new();
    };
    table_refs_for_reading(&tokens, grammar)
}

fn table_refs_for_reading<'a>(tokens: &[Token<'a>], grammar: &GrammarProfile) -> Vec<TableReference<'a>> {
    let mut out = Vec::new();
    visit_table_refs(tokens, grammar, |name, alias| {
        // Check every qualifier, retaining the final two components for relation matching.
        let mut parts = name.iter().step_by(2).map(|token| identifier_without_escapes(token, grammar)).rev();
        let Some(Some(name)) = parts.next() else { return };
        let schema = match parts.next() {
            Some(None) => return,
            Some(Some(schema)) => Some(schema),
            None => None,
        };
        if parts.all(|part| part.is_some()) {
            out.push(TableReference { schema, name, alias });
        }
    });
    out
}

/// Require relation evidence in every valid reading. A database qualifier must
/// identify this database. More distant locations cannot be resolved locally.
pub fn references_table_for_grammar(
    text: &str,
    grammar: &GrammarProfile,
    database: &str,
    schema: &str,
    table: &str,
    unambiguous: bool,
) -> bool {
    let Ok(readings) = readings_for_grammar(text, grammar) else { return false };
    let names = |token: &Token<'_>, name: &str| catalog_spelling_matches(token, name, grammar);
    readings.iter().all(|tokens| {
        tokens.split(|token| matches!(token, Token::Semicolon(_))).any(|statement| {
            let bare = unambiguous && !shadows_table(statement, table, grammar);
            let mut found = false;
            visit_table_refs(statement, grammar, |name, _| {
                found |= match name {
                    [t] => bare && names(t, table),
                    [s, _, t] => names(s, schema) && names(t, table),
                    [db, _, s, _, t] => names(db, database) && names(s, schema) && names(t, table),
                    _ => false,
                };
            });
            found
        })
    })
}

fn catalog_spelling_matches(token: &Token<'_>, target: &str, grammar: &GrammarProfile) -> bool {
    let Some(name) = identifier_without_escapes(token, grammar) else { return false };
    if grammar.lowercase_bare_catalog_identifiers && matches!(token, Token::Word(_)) {
        return name.to_ascii_lowercase() == target;
    }
    name == target || (grammar.catalog_identifier_case_may_be_ambiguous && name.eq_ignore_ascii_case(target))
}

/// A bare reference may resolve to a named common table expression in this statement.
/// Explicitly schema-qualified names, including those in its body, remain observable.
pub(super) fn shadows_table(tokens: &[Token<'_>], table: &str, grammar: &GrammarProfile) -> bool {
    let word =
        |i: usize, expected: &str| matches!(tokens.get(i), Some(Token::Word(w)) if w.eq_ignore_ascii_case(expected));
    let Some(first) = (0..tokens.len()).find(|&i| word(i, "with")) else { return false };
    (first..tokens.len()).any(|i| {
        let start = if word(i, "with") {
            i + 1 + usize::from(word(i + 1, "recursive"))
        } else if tokens[i] == Token::Punct(',') {
            i + 1
        } else {
            return false;
        };
        if !tokens.get(start).is_some_and(|t| catalog_spelling_matches(t, table, grammar)) {
            return false;
        }
        let mut at = crate::dialect::maintenance::group_end(tokens, start + 1).unwrap_or(start + 1);
        if !word(at, "as") {
            return false;
        }
        at += 1;
        if word(at, "not") {
            at += 1;
        }
        if word(at, "materialized") {
            at += 1;
        }
        tokens.get(at) == Some(&Token::Punct('('))
    })
}

pub(super) fn visit_table_refs<'a>(
    tokens: &[Token<'a>],
    grammar: &GrammarProfile,
    mut visit: impl FnMut(&[Token<'a>], Option<&'a str>),
) {
    let word = |i: usize| match tokens.get(i) {
        Some(Token::Word(w)) => Some((*w, false)),
        Some(Token::Quoted(w, _)) => Some((*w, true)),
        Some(Token::OpaqueIdentifier(raw)) => Some((*raw, true)),
        _ => None,
    };
    let keyword = |i: usize, list: &[&str]| matches!(tokens.get(i), Some(Token::Word(w)) if list.iter().any(|k| w.eq_ignore_ascii_case(k)));
    // Find the whole reference even if we can't report its name, so inspection can continue after it.
    let name_at = |mut i: usize| {
        let start = i;
        loop {
            let (w, quoted) = word(i)?;
            if !quoted && !bare_relation_name(w) {
                return None;
            }
            i += 1;
            if tokens.get(i) == Some(&Token::Punct('.')) && word(i + 1).is_some() {
                i += 1;
            } else {
                break;
            }
        }
        Some((&tokens[start..i], i))
    };
    let mut i = 0;
    while i < tokens.len() {
        let into = keyword(i, &["into", "update", "table", "insert", "delete", "merge"]);
        if !into && !keyword(i, &["from", "join", "using"]) {
            i += 1;
            continue;
        }
        i += 1;
        // T-SQL's `INSERT t`, `DELETE t` and `MERGE t` may leave out INTO and FROM.
        if keyword(i, &["into", "from"]) {
            i += 1;
        }
        while keyword(i, &["only", "lateral"]) {
            i += 1;
        }
        while let Some((name, next)) = name_at(i) {
            // `FROM generate_series(…)` is a function; `INSERT INTO t (a, b)` lists columns.
            if !into && tokens.get(next) == Some(&Token::Punct('(')) {
                i = next;
                break;
            }
            i = next;
            if keyword(i, &["as"]) {
                i += 1;
            }
            let alias = if let Some((a, quoted)) = word(i)
                && (quoted || !NOT_NAMES.iter().any(|k| a.eq_ignore_ascii_case(k)))
            {
                let alias = identifier_without_escapes(&tokens[i], grammar);
                i += 1;
                alias
            } else {
                None
            };
            visit(name, alias);
            if tokens.get(i) == Some(&Token::Punct(',')) {
                i += 1;
                continue;
            }
            break;
        }
    }
}

/// Whether suggested SQL creates an index under the supplied grammar.
pub fn creates_index_for_grammar(text: &str, grammar: &GrammarProfile) -> bool {
    readings_for_grammar(text, grammar)
        .is_ok_and(|readings| readings.iter().all(|tokens| (0..tokens.len()).any(|at| index_creation(&tokens[at..]))))
}

fn index_creation(tokens: &[Token<'_>]) -> bool {
    if !matches!(tokens.first(), Some(Token::Word(w)) if w.eq_ignore_ascii_case("create")) {
        return false;
    }
    for token in &tokens[1..] {
        match token {
            Token::Word(w) if w.eq_ignore_ascii_case("index") => return true,
            Token::Word(w)
                if ["unique", "clustered", "nonclustered", "columnstore", "spatial", "fulltext", "bitmap"]
                    .iter()
                    .any(|kind| w.eq_ignore_ascii_case(kind)) => {}
            _ => return false,
        }
    }
    false
}

/// Whether every index in a creation script includes all rows under the supplied grammar.
pub fn creates_unfiltered_index_for_grammar(text: &str, grammar: &GrammarProfile) -> bool {
    creates_index_for_grammar(text, grammar)
        && readings_for_grammar(text, grammar).is_ok_and(|readings| {
            !readings.is_empty()
                && readings.iter().all(|tokens| {
                    tokens.split(|t| matches!(t, Token::Semicolon(_))).filter(|statement| !statement.is_empty()).all(
                        |statement| {
                            index_creation(statement)
                                && grammar
                                    .implicit_statement_boundary
                                    .as_ref()
                                    .is_none_or(|boundary| (boundary.second_statement)(statement).is_none())
                                && !statement
                                    .iter()
                                    .any(|t| matches!(t, Token::Word(w) if w.eq_ignore_ascii_case("where")))
                        },
                    )
                })
        })
}

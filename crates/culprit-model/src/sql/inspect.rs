//! Grammar-scoped relation inspection for plan codecs and SQL consumers.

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
    for (name, _) in table_refs_for_grammar(text, grammar) {
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Aliases and their decoded relation names under the supplied grammar.
pub fn table_aliases_for_grammar(text: &str, grammar: &GrammarProfile) -> Vec<(String, String)> {
    table_refs_for_grammar(text, grammar).into_iter().filter_map(|(name, alias)| Some((alias?, name))).collect()
}

fn table_refs_for_grammar(text: &str, grammar: &GrammarProfile) -> Vec<(String, Option<String>)> {
    let Some(tokens) = grammar.modes.iter().find_map(|m| lex_for_grammar(text, grammar, *m).ok()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    visit_table_refs(&tokens, grammar, |relation, alias| {
        let table = match relation.schema {
            Some(schema) => format!("{schema}.{}", relation.name),
            None => relation.name.to_owned(),
        };
        out.push((table.to_ascii_lowercase(), alias.map(str::to_ascii_lowercase)));
    });
    out
}

/// Require relation evidence in every valid reading. Keep the final two components
/// separate so a single quoted identifier containing a dot remains a single name.
pub fn references_table_for_grammar(
    text: &str,
    grammar: &GrammarProfile,
    matches: impl Fn(Option<&str>, &str) -> bool,
) -> bool {
    let Ok(readings) = readings_for_grammar(text, grammar) else { return false };
    readings.iter().all(|tokens| {
        let mut found = false;
        visit_table_refs(tokens, grammar, |relation, _| {
            found |= matches(relation.schema, relation.name);
        });
        found
    })
}

struct RelationName<'a> {
    schema: Option<&'a str>,
    name: &'a str,
}

impl<'a> RelationName<'a> {
    fn from_tokens(tokens: &[Token<'a>], grammar: &GrammarProfile) -> Option<Self> {
        let mut components = tokens.iter().step_by(2).map(|token| identifier_without_escapes(token, grammar));
        let mut name = components.next()??;
        let mut schema = None;
        for component in components {
            schema = Some(name);
            name = component?;
        }
        Some(Self { schema, name })
    }
}

fn visit_table_refs<'a>(
    tokens: &[Token<'a>],
    grammar: &GrammarProfile,
    mut visit: impl FnMut(RelationName<'a>, Option<&'a str>),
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
            if !quoted && (w.starts_with('@') || NOT_NAMES.iter().any(|k| w.eq_ignore_ascii_case(k))) {
                return None;
            }
            i += 1;
            if tokens.get(i) == Some(&Token::Punct('.')) && word(i + 1).is_some() {
                i += 1;
            } else {
                break;
            }
        }
        Some((RelationName::from_tokens(&tokens[start..i], grammar), i))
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
            if let Some(name) = name {
                visit(name, alias);
            }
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

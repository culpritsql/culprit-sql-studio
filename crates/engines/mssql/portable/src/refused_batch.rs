//! The text of a batch that SQL Server may have refused.
//!
//! The server keeps the text of a batch also if something in it means nothing, as after the errors 207, 213, 243, 4104,
//! 4121, 8101, 8144 and 10709. A value that an application sent without its quotes then stands where a name should, as
//! `Mary` in `name = Mary`, and the masking of values leaves names readable. No view tells whether the last batch of an
//! idle session was refused: `prev_error` is the error of the batch before it, and a good batch can lack a plan too.
//!
//! So a name stays where only a name can be: a table, a column before a comparison, the columns of an INSERT. Where a
//! value can be, it stays only as a column of a table that the batch names, as in `o.id = l.order_id`. SQL Server keeps no
//! text after a syntax error. That's also its answer to a function that it doesn't know, so a name directly before a
//! parenthesis is a function, unless it has a dot.
//!
//! Two values stay readable, because without the names there nobody could read such a text any more: one before its
//! comparison, as in `WHERE Mary = name`, and one alone in the list of a SELECT that certainly fills no table: it begins the
//! batch or comes after a semicolon, and has a FROM and no INTO. Everywhere else the name is hidden.
use culprit_model::Digest;
use culprit_model::plan::DefinitionPayload;
use culprit_model::sql::lexer::{Token, readings_for_grammar};
use std::collections::BTreeSet;
use std::ops::Range;

/// A clause of its own, with names in it.
const CLAUSES: [&str; 22] = [
    "APPLY",
    "BY",
    "CROSS",
    "EXCEPT",
    "FOR",
    "FROM",
    "FULL",
    "GROUP",
    "HAVING",
    "INNER",
    "INTERSECT",
    "INTO",
    "JOIN",
    "LEFT",
    "ON",
    "OPTION",
    "ORDER",
    "OUTER",
    "RIGHT",
    "UNION",
    "USING",
    "WHERE",
];
/// A new comparison inside the same list or clause.
const CONDITIONS: [&str; 3] = ["AND", "OR", "WHEN"];
const BEFORE_A_VALUE: [&str; 7] = ["BETWEEN", "DEFAULT", "ELSE", "LIKE", "PRINT", "RETURN", "THEN"];
/// Words that don't change what can follow.
const NEUTRAL: [&str; 24] = [
    "ALL",
    "ANY",
    "AS",
    "ASC",
    "CASE",
    "CURRENT_TIMESTAMP",
    "CURRENT_USER",
    "DESC",
    "DISTINCT",
    "END",
    "ESCAPE",
    "EXISTS",
    "IN",
    "IS",
    "MAX",
    "NOT",
    "NULL",
    "OVER",
    "SESSION_USER",
    "SOME",
    "SYSTEM_USER",
    "TABLE",
    "TOP",
    "VALUES",
];
const BEFORE_A_TABLE: [&str; 8] = ["APPLY", "DELETE", "FROM", "INTO", "JOIN", "UPDATE", "USING", "WITH"];
/// A list of values comes after these.
const BEFORE_VALUES: [&str; 2] = ["OUTPUT", "VALUES"];
/// The parenthesis after a name that follows one of these has columns in it.
const BEFORE_A_NAME_WITH_COLUMNS: [&str; 4] = ["INSERT", "INTO", "TABLE", "WITH"];
/// In the parenthesis of WITH and OPTION only the hints that SQL Server has are certainly no value.
const BEFORE_VALUES_IN_PARENTHESES: [&str; 6] = ["IN", "OPTION", "RAISERROR", "TOP", "VALUES", "WITH"];
const HINTS: [&str; 22] = [
    "FORCESCAN",
    "FORCESEEK",
    "HOLDLOCK",
    "INDEX",
    "MAXDOP",
    "NOEXPAND",
    "NOLOCK",
    "NOWAIT",
    "PAGLOCK",
    "READCOMMITTED",
    "READCOMMITTEDLOCK",
    "READPAST",
    "READUNCOMMITTED",
    "RECOMPILE",
    "REPEATABLEREAD",
    "ROWLOCK",
    "SERIALIZABLE",
    "SNAPSHOT",
    "TABLOCK",
    "TABLOCKX",
    "UPDLOCK",
    "XLOCK",
];

/// A whole batch without its values, also if the server refused it or hasn't understood it yet.
pub fn batch_payload(raw: &str) -> DefinitionPayload {
    let mut payload = DefinitionPayload::sql_with_grammar(raw, &crate::GRAMMAR);
    if let DefinitionPayload::Available { text, sha256, .. } = &mut payload {
        *text = mask_names_that_can_be_values(text);
        *sha256 = Digest::sha256(text.as_bytes());
    }
    payload
}

/// The text with `…` for each name that can be a value. Whatever looks like a value is masked already.
fn mask_names_that_can_be_values(masked: &str) -> String {
    let Ok(readings) = readings_for_grammar(masked, &crate::GRAMMAR) else { return "…".to_owned() };
    let mut hidden = BTreeSet::new();
    for tokens in &readings {
        // The aliases of a SELECT come after the list that uses them.
        let tables = read(tokens, &BTreeSet::new()).tables;
        let found = read(tokens, &tables).hidden;
        hidden.extend(
            found.into_iter().map(|name| (start(masked, tokens[name.start]), end(masked, tokens[name.end - 1]))),
        );
    }
    let mut shown = String::with_capacity(masked.len());
    let mut from = 0;
    for (start, end) in hidden {
        if start >= from {
            shown.push_str(&masked[from..start]);
            shown.push('…');
        }
        from = from.max(end);
    }
    shown.push_str(&masked[from..]);
    shown
}

fn raw(token: Token<'_>) -> Option<&str> {
    match token {
        Token::Word(name) | Token::Quoted(name, _) | Token::OpaqueIdentifier(name) => Some(name),
        Token::Semicolon(_) | Token::Punct(_) => None,
    }
}

fn start(text: &str, token: Token<'_>) -> usize {
    raw(token).map_or(0, |name| name.as_ptr() as usize - text.as_ptr() as usize - quote(token))
}

fn end(text: &str, token: Token<'_>) -> usize {
    raw(token).map_or(0, |name| start(text, token) + name.len() + 2 * quote(token))
}

fn quote(token: Token<'_>) -> usize {
    usize::from(matches!(token, Token::Quoted(..)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Name,
    Value,
}

/// The whole batch, or one parenthesis in it.
#[derive(Clone, Copy)]
struct Part {
    /// What comes after the next comma.
    each: Place,
    now: Place,
    /// The AND of a BETWEEN is still to come.
    between: bool,
    /// Tables are listed here.
    tables: bool,
}

impl Part {
    fn of(each: Place) -> Self {
        Self { each, now: each, between: false, tables: false }
    }
}

/// What came directly before.
#[derive(Clone, PartialEq, Eq)]
enum Before {
    Nothing,
    Comma,
    Keyword(String),
    /// A name, and the keyword that came before it.
    Name(Option<String>),
}

#[derive(Default)]
struct Found {
    /// The tokens of each name that can be a value.
    hidden: Vec<Range<usize>>,
    tables: BTreeSet<String>,
}

fn read(tokens: &[Token<'_>], tables: &BTreeSet<String>) -> Found {
    let only_read = selects_that_only_read(tokens);
    let mut found = Found::default();
    let mut parts = vec![Part::of(Place::Name)];
    let mut before = Before::Nothing;
    // A batch can begin with the name of a procedure. Its arguments follow, and a text among them needs no quotes.
    let mut calls = true;
    let mut alias_follows = false;
    let mut at = 0;
    while let Some(&token) = tokens.get(at) {
        let depth = parts.len();
        let Some(part) = parts.last_mut() else { break };
        let (Token::Word(_) | Token::Quoted(..) | Token::OpaqueIdentifier(_)) = token else {
            match token {
                Token::Punct('(') => {
                    let values = match &before {
                        _ if is_word(tokens.get(at + 1), "SELECT") => false,
                        Before::Name(after) => {
                            !after.as_deref().is_some_and(|word| BEFORE_A_NAME_WITH_COLUMNS.contains(&word))
                        }
                        Before::Keyword(word) if BEFORE_VALUES_IN_PARENTHESES.contains(&word.as_str()) => true,
                        _ => part.now == Place::Value,
                    };
                    parts.push(Part::of(if values { Place::Value } else { Place::Name }));
                }
                Token::Punct(')') if depth > 1 => {
                    parts.pop();
                    alias_follows = parts.last().is_some_and(|part| part.tables);
                }
                Token::Punct(',') => (part.now, part.between) = (part.each, false),
                // `EXEC @result = a_procedure`
                Token::Punct('=') if calls => {}
                // A `*` for all columns has no name after it.
                Token::Punct('=' | '<' | '>' | '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^' | '~') => {
                    part.now = Place::Value;
                }
                Token::Semicolon(_) => {
                    parts = vec![Part::of(Place::Name)];
                    calls = false;
                }
                _ => {}
            }
            before = if token == Token::Punct(',') { Before::Comma } else { Before::Nothing };
            alias_follows &= token == Token::Punct(')');
            at += 1;
            continue;
        };
        let until = name_end(tokens, at);
        let name = &tokens[at..until];
        let opens = tokens.get(until) == Some(&Token::Punct('('));
        if let Some(word) = keyword(name, opens) {
            match word.as_str() {
                "SELECT" if !only_read.contains(&at) => *part = Part::of(Place::Value),
                word if BEFORE_VALUES.contains(&word) => *part = Part::of(Place::Value),
                "AND" if part.between => part.between = false,
                word if CONDITIONS.contains(&word) => part.now = Place::Name,
                word if BEFORE_A_VALUE.contains(&word) => (part.now, part.between) = (Place::Value, word == "BETWEEN"),
                word if NEUTRAL.contains(&word) => {}
                _ => *part = Part::of(Place::Name),
            }
            let neutral = NEUTRAL.contains(&word.as_str());
            if !neutral {
                part.tables = BEFORE_A_TABLE.contains(&word.as_str());
                calls = matches!(word.as_str(), "EXEC" | "EXECUTE");
            }
            alias_follows &= word == "AS";
            before = Before::Keyword(word);
            at = until;
            continue;
        }
        let variable = matches!(token, Token::Word(name) if name.starts_with('@'));
        let after = match &before {
            Before::Keyword(word) => Some(word.clone()),
            _ => None,
        };
        let table = part.tables
            && (before == Before::Comma || after.as_deref().is_some_and(|word| BEFORE_A_TABLE.contains(&word)));
        if calls && !variable {
            calls = false;
            *part = Part::of(Place::Value);
        } else if part.now == Place::Value {
            // `type::method(1)` can be anything.
            let function =
                opens && name.len() == 1 && at.checked_sub(1).is_none_or(|before| tokens[before] != Token::Punct(':'));
            if !function && !is_no_value(name, tables) {
                found.hidden.push(at..until);
            }
        } else if (table || alias_follows)
            && let Some(name) = name.last().copied().and_then(raw)
        {
            found.tables.insert(name.to_lowercase());
        }
        alias_follows = table;
        before = Before::Name(after);
        at = until;
    }
    found
}

/// The places of the SELECTs that certainly read a table and fill none.
fn selects_that_only_read(tokens: &[Token<'_>]) -> BTreeSet<usize> {
    let mut found = BTreeSet::new();
    let mut open = vec![None];
    let begins = |at: usize| at == 0 || matches!(tokens[at - 1], Token::Semicolon(_));
    for (at, &token) in tokens.iter().enumerate() {
        match token {
            Token::Punct('(') => open.push(None),
            Token::Punct(')') if open.len() > 1 => drop(open.pop()),
            Token::Semicolon(_) => open = vec![None],
            Token::Word(_) => match (keyword(&tokens[at..=at], false), open.last_mut()) {
                (Some(word), Some(select)) if word == "SELECT" => *select = Some(at).filter(|at| begins(*at)),
                // `IS DISTINCT FROM` reads nothing.
                (Some(word), Some(select)) if word == "FROM" && at > 0 && !is_word(tokens.get(at - 1), "DISTINCT") => {
                    found.extend(*select);
                }
                (Some(word), Some(select)) if word == "INTO" => {
                    if let Some(fills) = select.take() {
                        found.remove(&fills);
                    }
                }
                (Some(word), Some(select)) if is_statement(&word) => *select = None,
                _ => {}
            },
            _ => {}
        }
    }
    found
}

/// The keyword in capitals. A name with a dot isn't one.
fn keyword(name: &[Token<'_>], opens: bool) -> Option<String> {
    let [Token::Word(word)] = name else { return None };
    let word = word.to_ascii_uppercase();
    // `LEFT(name, 1)` is a function.
    if opens && matches!(word.as_str(), "LEFT" | "RIGHT") {
        return None;
    }
    let known: [&[&str]; 5] = [&CLAUSES, &CONDITIONS, &BEFORE_A_VALUE, &BEFORE_VALUES, &NEUTRAL];
    (known.iter().any(|words| words.contains(&word.as_str())) || is_statement(&word)).then_some(word)
}

fn is_statement(word: &str) -> bool {
    !NEUTRAL.contains(&word)
        && (matches!(word, "EXEC" | "EXECUTE") || crate::mssql_statement_keywords().contains(&word))
}

fn is_word(token: Option<&Token<'_>>, word: &str) -> bool {
    matches!(token, Some(Token::Word(found)) if found.eq_ignore_ascii_case(word))
}

/// Where the name that starts at `at` ends, with all its dots.
fn name_end(tokens: &[Token<'_>], at: usize) -> usize {
    let mut end = at + 1;
    loop {
        let dots = tokens[end..].iter().take_while(|token| **token == Token::Punct('.')).count();
        if dots == 0 || tokens.get(end + dots).copied().and_then(raw).is_none() {
            return end;
        }
        end += dots + 1;
    }
}

/// A column of a table of the batch, a part of a variable or a hint. In brackets or double quotes it can only be a name.
fn is_no_value(name: &[Token<'_>], tables: &BTreeSet<String>) -> bool {
    let bare = |token: &Token<'_>| matches!(token, Token::Word(_));
    if !name.iter().any(bare) {
        return true;
    }
    match name {
        [Token::Word(word)] => word.starts_with('@') || HINTS.iter().any(|hint| word.eq_ignore_ascii_case(hint)),
        [table, Token::Punct('.'), column] => {
            let table = raw(*table).unwrap_or_default().to_lowercase();
            (tables.contains(&table) || table.starts_with('@') || table == "inserted" || table == "deleted")
                && raw(*column).is_some_and(|column| !column.contains('@'))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;

//! Statement boundaries and read admission under a roster-issued engine policy.

use std::ops::Range;

#[cfg(not(culprit_browser_catalog))]
use serde::{Deserialize, Serialize};
#[cfg(not(culprit_browser_catalog))]
use ts_rs::TS;

use crate::dialect::{GrammarProfile, ImplicitStatementBoundary, ReadSafetyProfile};
use crate::sql::lexer::{Token, lex_with_spans, readings_for_grammar};
#[cfg(not(culprit_browser_catalog))]
use crate::{Error, ErrorCode, ErrorDetail, Result, error_detail::StatementProblem, t};

/// What a statement does, for the question asked before it changes data on production.
#[cfg(not(culprit_browser_catalog))]
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
pub struct StatementCheck {
    /// One statement that only reads: it runs without asking, inside a read-only transaction where the engine has one.
    pub reads_only: bool,
    /// The leading keyword, e.g. `UPDATE`.
    pub verb: String,
    /// Why this one deserves a second look (it touches every row, or removes an object), when it does.
    pub warning: Option<String>,
    /// Why the text can't run as one statement (several statements, an unclosed quote), when it can't.
    pub problem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub problem_kind: Option<StatementProblem>,
}

#[cfg(not(culprit_browser_catalog))]
impl StatementCheck {
    /// Whether the statement's leading verb has a read-shaped query/inspection form (`SELECT`, `WITH`, `TABLE`,
    /// `VALUES`, `SHOW`, `EXPLAIN`), independently of whether it also passed `reads_only` validation.
    pub fn is_read_shaped(&self) -> bool {
        matches!(self.verb.as_str(), "SELECT" | "WITH" | "TABLE" | "VALUES" | "SHOW" | "EXPLAIN")
    }
}

#[cfg(not(culprit_browser_catalog))]
fn too_many() -> Error {
    Error::invalid(t!("core.sql.several_statements"))
        .with_hint(t!("core.sql.several_statements_hint"))
        .with_detail(ErrorDetail::Statement(StatementProblem::Multiple))
}

fn single_statement_slice_for_grammar<'a, E>(
    text: &'a str,
    grammar: &GrammarProfile,
    on_lex: impl Fn(crate::error_detail::LexError) -> E,
    on_multiple: impl Fn() -> E,
    on_empty: impl FnOnce() -> E,
    on_second: impl FnOnce(&ImplicitStatementBoundary, &'a str) -> E,
) -> std::result::Result<&'a str, E> {
    let mut cut: Option<usize> = None;
    for (n, tokens) in readings_for_grammar(text, grammar).map_err(&on_lex)?.into_iter().enumerate() {
        let first_semicolon = tokens.iter().position(|t| matches!(t, Token::Semicolon(_)));
        let end = match first_semicolon {
            Some(at) => {
                if tokens[at + 1..].iter().any(|t| !matches!(t, Token::Semicolon(_))) {
                    return Err(on_multiple());
                }
                let Token::Semicolon(offset) = tokens[at] else { unreachable!() };
                offset
            }
            None => text.len(),
        };
        if n > 0 && cut != Some(end) {
            return Err(on_multiple());
        }
        cut = Some(end);
    }
    let statement = text[..cut.unwrap_or(text.len())].trim();
    let readings = readings_for_grammar(statement, grammar).map_err(&on_lex)?;
    if statement.is_empty() || readings.iter().any(|tokens| tokens.is_empty()) {
        return Err(on_empty());
    }
    // T-SQL runs consecutive statements without a semicolon between them: `SELECT 1 COMMIT CREATE TABLE …` is three.
    if let Some(boundary) = &grammar.implicit_statement_boundary
        && let Some(word) = readings.iter().find_map(|tokens| (boundary.second_statement)(tokens))
    {
        return Err(on_second(boundary, word));
    }
    Ok(statement)
}

#[cfg(not(culprit_browser_catalog))]
pub fn single_statement_for_grammar<'a>(text: &'a str, grammar: &GrammarProfile) -> Result<&'a str> {
    single_statement_slice_for_grammar(
        text,
        grammar,
        Error::from,
        too_many,
        || Error::invalid(t!("core.sql.no_statement")).with_detail(ErrorDetail::Statement(StatementProblem::Empty)),
        |boundary, word| too_many().with_hint((boundary.error_hint)(word)),
    )
}

/// Byte ranges of semicolon-delimited statements, separately for every modeled
/// quoting mode and in the same mode order for every input of a given syntax.
/// A range starts at the first SQL token and ends after the terminator, or after
/// the last token at EOF. On a lexical error, only completed ranges are returned
/// for that mode.
pub fn statement_spans(text: &str, grammar: &GrammarProfile) -> Vec<Vec<Range<usize>>> {
    grammar
        .modes
        .iter()
        .map(|&mode| {
            let mut spans = Vec::new();
            let mut start = None;
            let mut end = 0;
            let result = lex_with_spans(text, grammar, mode, &mut Vec::new(), &mut |_| {}, &mut |_| {}, &mut |token| {
                if text.as_bytes()[token.start] == b';' {
                    if let Some(start) = start.take() {
                        spans.push(start..token.end);
                    }
                } else {
                    start.get_or_insert(token.start);
                    end = token.end;
                }
            });
            if result.is_ok()
                && let Some(start) = start
            {
                spans.push(start..end);
            }
            spans
        })
        .collect()
}

/// Words that change data or state wherever they appear in a read-shaped statement: data-modifying CTEs, SELECT INTO,
/// EXPLAIN ANALYZE (which runs the statement).
const WRITES: &[&str] = &[
    "INSERT", "UPDATE", "DELETE", "MERGE", "UPSERT", "INTO", "ANALYZE", "ANALYSE", "TRUNCATE",
    // SQL Server table hints that take update or exclusive locks.
    "UPDLOCK", "XLOCK", "TABLOCKX",
];

/// Families of built-ins with side effects that a read-only transaction doesn't stop.
fn side_effect_family(policy: &ReadSafetyProfile, name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    (policy.mutating_function)(&name) || (policy.side_effect_family)(&name)
}

/// Classify a read using the grammar and policy of the admitted engine.
pub fn reads_only_for_grammar(text: &str, engine: crate::Engine) -> bool {
    reads_only_for_profile(text, engine.spec())
}

/// Classify a read using an explicit grammar and read-safety policy without allocating error messages.
pub fn reads_only_with_policy(text: &str, grammar: &GrammarProfile, policy: &ReadSafetyProfile) -> bool {
    single_statement_slice_for_grammar(text, grammar, |_| (), || (), || (), |_, _| ())
        .is_ok_and(|statement| statement_reads_only_for_grammar(statement, grammar, policy))
}

fn reads_only_for_profile(text: &str, profile: &crate::Profile) -> bool {
    reads_only_with_policy(text, profile.grammar(), profile.read_safety())
}

/// Return the admitted read using the owner's grammar and read-safety facts.
#[cfg(not(culprit_browser_catalog))]
pub fn read_only_statement_for_grammar(text: &str, engine: crate::Engine) -> Result<&str> {
    read_only_statement_for_profile(text, engine.spec())
}

#[cfg(not(culprit_browser_catalog))]
fn read_only_statement_for_profile<'a>(text: &'a str, profile: &crate::Profile) -> Result<&'a str> {
    read_only_statement_with_policy(text, profile.grammar(), profile.read_safety())
}

#[cfg(not(culprit_browser_catalog))]
fn read_only_statement_with_policy<'a>(
    text: &'a str,
    grammar: &GrammarProfile,
    policy: &ReadSafetyProfile,
) -> Result<&'a str> {
    let statement = single_statement_for_grammar(text, grammar)?;
    if statement_reads_only_for_grammar(statement, grammar, policy) {
        Ok(statement)
    } else {
        Err(Error::new(ErrorCode::PermissionDenied, t!("engine.execution.reads_only"))
            .with_hint(t!("engine.execution.reads_only_hint")))
    }
}

fn statement_reads_only_for_grammar(statement: &str, grammar: &GrammarProfile, policy: &ReadSafetyProfile) -> bool {
    let advisory = |w: &str| policy.deny_advisory_function_names && w.to_ascii_lowercase().contains("advisory");
    let Ok(readings) = readings_for_grammar(statement, grammar) else { return false };
    readings.iter().all(|tokens| {
        let words: Vec<(usize, String)> = tokens
            .iter()
            .enumerate()
            .filter_map(|(i, t)| match t {
                Token::Word(w) => Some((i, w.to_ascii_uppercase())),
                _ => None,
            })
            .collect();
        let Some((start, first)) = words.first() else { return false };
        if !policy.read_starts.contains(&first.as_str()) {
            return false;
        }
        // SQLite can apply a pragma during preparation, before EXPLAIN returns any rows.
        if policy.deny_explain_pragma && first == "EXPLAIN" {
            let is_word = |offset: usize, expected: &str| {
                matches!(tokens.get(start + offset), Some(Token::Word(word)) if word.eq_ignore_ascii_case(expected))
            };
            if is_word(1, "pragma") || (is_word(1, "query") && is_word(2, "plan") && is_word(3, "pragma")) {
                return false;
            }
        }
        let functions = policy.side_effect_functions;
        let unsafe_call = |name: &str| {
            functions.iter().any(|f| f.eq_ignore_ascii_case(name)) || advisory(name) || side_effect_family(policy, name)
        };
        let keywords_ok = words.iter().enumerate().all(|(n, (at, word))| {
            let previous = n.checked_sub(1).map(|p| words[p].1.as_str());
            let calls = matches!(tokens.get(at + 1), Some(Token::Punct('(')));
            let locking = word == "SHARE" && matches!(previous, Some("FOR") | Some("IN") | Some("KEY"));
            // NEXT VALUE FOR advances a sequence (SQL Server, MariaDB): a write a read-only transaction doesn't undo.
            let sequence = policy.deny_next_value_for && word == "VALUE" && previous == Some("NEXT");
            !(WRITES.contains(&word.as_str()) || locking || sequence || (calls && unsafe_call(word)))
        });
        // A quoted name can call a function too ("pg_terminate_backend"(…), [openquery](…), `get_lock`(…)). Compare its
        // unescaped name; a name the lexer can't decode (escapes, Postgres U&"…") is treated as unsafe.
        let quoted_ok = tokens.iter().enumerate().all(|(at, token)| {
            if !matches!(tokens.get(at + 1), Some(Token::Punct('('))) {
                return true;
            }
            let (raw, close) = match token {
                Token::Quoted(raw, close) => (raw, close),
                Token::OpaqueIdentifier(_) => return false,
                _ => return true,
            };
            let unicode = at >= 2
                && matches!(tokens[at - 1], Token::Punct('&'))
                && matches!(tokens[at - 2], Token::Word(w) if w.eq_ignore_ascii_case("u"));
            if unicode || raw.contains('\\') {
                return false;
            }
            let doubled = String::from_utf8(vec![*close, *close]).unwrap_or_default();
            !unsafe_call(&raw.replace(&doubled, &(*close as char).to_string()))
        });
        keywords_ok && quoted_ok
    })
}

#[cfg(not(culprit_browser_catalog))]
pub fn check_for_grammar(text: &str, engine: crate::Engine) -> StatementCheck {
    check_for_profile(text, engine.spec())
}

#[cfg(not(culprit_browser_catalog))]
fn check_for_profile(text: &str, profile: &crate::Profile) -> StatementCheck {
    let grammar = profile.grammar();
    let statement = match single_statement_for_grammar(text, grammar) {
        Ok(statement) => statement,
        Err(e) => {
            let problem_kind = match e.detail {
                Some(ErrorDetail::Statement(problem)) => Some(problem),
                _ => None,
            };
            return StatementCheck {
                reads_only: false,
                verb: String::new(),
                warning: None,
                problem: Some(e.message),
                problem_kind,
            };
        }
    };
    let reads = statement_reads_only_for_grammar(statement, grammar, profile.read_safety());
    let words: Vec<String> = readings_for_grammar(statement, grammar)
        .ok()
        .and_then(|r| r.into_iter().next())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|t| match t {
            Token::Word(w) => Some(w.to_ascii_uppercase()),
            _ => None,
        })
        .collect();
    let verb = words.first().cloned().unwrap_or_default();
    let has = |w: &str| words.iter().any(|x| x == w);
    let warning = match verb.as_str() {
        _ if reads => None,
        "UPDATE" | "DELETE" if !has("WHERE") => Some(t!("core.sql.warning.no_where")),
        "TRUNCATE" => Some(t!("core.sql.warning.truncate")),
        "DROP" => Some(t!("core.sql.warning.drop")),
        "ALTER" => Some(t!("core.sql.warning.alter")),
        "SELECT" | "WITH" | "TABLE" | "VALUES" | "SHOW" | "EXPLAIN" => Some(t!("core.sql.warning.may_write")),
        _ => None,
    };
    StatementCheck { reads_only: reads, verb, warning, problem: None, problem_kind: None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_advancement_depends_on_the_owners_policy_and_both_keywords() {
        let engine = crate::advice_sql::tests::test_engine();
        let grammar = engine.grammar();
        let policy = ReadSafetyProfile { deny_next_value_for: true, ..*engine.read_safety() };
        let sequence = "SELECT NEXT VALUE FOR order_numbers";
        assert!(!reads_only_with_policy(sequence, grammar, &policy));
        for ordinary in ["SELECT value FROM orders", "SELECT next FROM orders", "SELECT 'next value'"] {
            assert!(reads_only_with_policy(ordinary, grammar, &policy), "{ordinary}");
        }
        assert!(reads_only_with_policy(sequence, grammar, engine.read_safety()));
    }
}

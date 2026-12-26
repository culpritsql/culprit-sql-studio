//! Which objects a batch changes, by their names in the text.
//!
//! The definition of a procedure, function, trigger or view takes its whole batch. A table can be altered or emptied
//! anywhere in a batch, also under a condition. A string of SQL and a procedure hide what they change.

use culprit_model::sql::identifier_without_escapes;
use culprit_model::sql::lexer::{Token, readings_for_grammar};

const DEFINED: [&str; 5] = ["PROC", "PROCEDURE", "FUNCTION", "TRIGGER", "VIEW"];

/// Whether the batch changes the object that the catalog of its database calls `schema.name`.
///
/// A name without its schema doesn't count, because several schemas can have an object of that name.
pub fn changes_object(batch: &str, object: &str) -> bool {
    let Ok(readings) = readings_for_grammar(batch, &crate::GRAMMAR) else { return false };
    let object = object.to_lowercase();
    let names_it = |tokens: &Vec<Token<'_>>| changed(tokens).any(|name| name.to_lowercase() == object);
    !readings.is_empty() && readings.iter().all(names_it)
}

fn changed(tokens: &[Token<'_>]) -> impl Iterator<Item = String> {
    let definition = defined(tokens);
    // The statements in its body don't run.
    let read: &[Token<'_>] = if definition.is_some() { &[] } else { tokens };
    let tables = (0..read.len()).filter_map(|at| {
        let rest = &read[at..];
        name(after(rest, &["ALTER", "TABLE"]).or_else(|| after(rest, &["TRUNCATE", "TABLE"]))?)
    });
    definition.and_then(name).into_iter().chain(tables)
}

/// What follows the kind of the object that the batch defines.
fn defined<'t, 'a>(tokens: &'t [Token<'a>]) -> Option<&'t [Token<'a>]> {
    let ways = [&["CREATE", "OR", "ALTER"][..], &["CREATE"], &["ALTER"]];
    let kind = ways.into_iter().find_map(|words| after(tokens, words))?;
    DEFINED.into_iter().find_map(|word| after(kind, &[word]))
}

fn after<'t, 'a>(tokens: &'t [Token<'a>], words: &[&str]) -> Option<&'t [Token<'a>]> {
    let is =
        |(token, word): (&Token<'_>, &&str)| matches!(token, Token::Word(found) if found.eq_ignore_ascii_case(word));
    (tokens.len() >= words.len() && tokens.iter().zip(words).all(is)).then(|| &tokens[words.len()..])
}

/// Exactly a schema and a name. With a third part it can be in another database.
fn name(tokens: &[Token<'_>]) -> Option<String> {
    let [schema, Token::Punct('.'), object, rest @ ..] = tokens else { return None };
    if matches!(rest, [Token::Punct('.'), ..]) {
        return None;
    }
    let part = |token| identifier_without_escapes(token, &crate::GRAMMAR);
    Some(format!("{}.{}", part(schema)?, part(object)?))
}

#[cfg(test)]
mod tests;

//! T-SQL statement marking, hint/statistics inspection, defaults, procedure headers, and relational inputs.

use crate::engines::native_filter_grammar;
use crate::sql::lexer::{Token, readings_for_grammar};

mod procedure_parameters;
mod relational_inputs;

pub use culprit_mssql::catalog::defaults::{DefaultGenerator, mssql_default_generator};
pub use procedure_parameters::mssql_procedure_table_parameters;
pub use relational_inputs::{
    MssqlRelationName, MssqlRelationReference, mssql_declared_table_variable, mssql_redacted_relational_references,
    mssql_relational_references,
};

/// Whether T-SQL explicitly asks to compile a statement on every run with `OPTION (RECOMPILE)`, including a list
/// with other query hints. Literals, comments and quoted names cannot supply the hint; unreadable text is unknown.
pub fn has_mssql_recompile_hint(text: &str) -> bool {
    crate::engines::native_policy::mssql().compilation_recheck_directive().is_some_and(|directive| {
        crate::sql::has_compilation_directive(text, crate::engines::native_filter_grammar(), directive)
    })
}

pub use crate::engines::mssql_statistics_target;

/// The keywords after which [`mark_mssql_statements`] puts its marker: one starts every statement Query Store records.
const MARKED_KEYWORDS: [&str; 7] = ["SELECT", "INSERT", "UPDATE", "DELETE", "MERGE", "EXEC", "EXECUTE"];

/// What `CREATE` or `ALTER` defines when its body is kept as text: everything after it is the module's definition.
const MODULES: [&str; 5] = ["PROC", "PROCEDURE", "FUNCTION", "TRIGGER", "VIEW"];

/// T-SQL `text` with ` {marker}` (a comment) after every SELECT, INSERT, UPDATE, DELETE, MERGE, EXEC and EXECUTE
/// keyword, so SQL Server's Query Store, which keeps each statement of a batch with its own text, records every one of
/// them with the marker. Strings, quoted names and comments are left alone, and a comment between two tokens changes
/// nothing the server runs. Unchanged when there is no such keyword, when this lexer can't read the text (the server
/// then sees what was written), and when the text defines a procedure, function, trigger or view: the marker would
/// become part of its body, and every statement it runs would be left out of the workload for good.
pub fn mark_mssql_statements(text: &str, marker: &str) -> String {
    let Ok(readings) = readings_for_grammar(text, native_filter_grammar()) else { return text.to_string() };
    let ends = |tokens: &[Token<'_>]| -> Option<Vec<usize>> {
        let words: Vec<&str> =
            tokens.iter().filter_map(|t| if let Token::Word(w) = t { Some(*w) } else { None }).collect();
        let is = |w: Option<&&str>, list: &[&str]| w.is_some_and(|w| list.iter().any(|k| w.eq_ignore_ascii_case(k)));
        let defines_module = words.iter().enumerate().any(|(i, w)| {
            is(Some(w), &["CREATE", "ALTER"])
                && (is(words.get(i + 1), &MODULES) || (is(words.get(i + 1), &["OR"]) && is(words.get(i + 3), &MODULES)))
        });
        if defines_module {
            return None;
        }
        Some(
            words
                .iter()
                .filter(|w| is(Some(w), &MARKED_KEYWORDS))
                .map(|w| (w.as_ptr() as usize - text.as_ptr() as usize, w.len()))
                // `#select` (a temporary table) and `x.update` are names, not statements.
                .filter(|(at, _)| !matches!(at.checked_sub(1).map(|b| text.as_bytes()[b]), Some(b'#' | b'.')))
                .map(|(at, len)| at + len)
                .collect(),
        )
    };
    let mut readings = readings.iter().map(|tokens| ends(tokens));
    let Some(Some(ends)) = readings.next() else { return text.to_string() };
    // Every reading (QUOTED_IDENTIFIER on and off) must put the markers in the same places.
    if readings.any(|other| other.as_ref() != Some(&ends)) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + ends.len() * (marker.len() + 1));
    let mut from = 0;
    for end in ends {
        out.push_str(&text[from..end]);
        out.push(' ');
        out.push_str(marker);
        from = end;
    }
    out.push_str(&text[from..]);
    out
}

//! What a statement may show if the server gave up before it had looked up all of its names.
use culprit_model::{
    GrammarProfile,
    dialect::DoubleQuote,
    plan::DefinitionPayload,
    sql::scanner::{RawSpan, ScanOptions, scan_spans},
};

/// The names of a statement that the server had looked up when it refused it.
pub(super) enum LookedUp<'a> {
    EveryName,
    /// It has no such table, and looked no further.
    Only {
        table: &'a str,
    },
    Nothing,
}

/// The words of a statement's form that PostgreSQL doesn't reserve, so they aren't among the grammar's.
/// https://www.postgresql.org/docs/current/sql-keywords-appendix.html
const FORM: [&str; 18] = [
    "between",
    "by",
    "conflict",
    "delete",
    "exists",
    "explain",
    "first",
    "insert",
    "last",
    "merge",
    "nothing",
    "nulls",
    "over",
    "partition",
    "recursive",
    "set",
    "update",
    "values",
];

/// The masked statement in which every other name is a `?` too. Nobody knows which of them is a value without its quotes.
pub(super) fn with_only(table: &str, statement: &str, grammar: &GrammarProfile) -> DefinitionPayload {
    let shown = DefinitionPayload::sql_with_grammar(statement, grammar);
    let DefinitionPayload::Available { text, is_cut, .. } = &shown else { return shown };
    let parts: Vec<_> = table.split('.').collect();
    let is_known = |word: &str| {
        let folded = word.to_ascii_lowercase();
        grammar.is_reserved_identifier(word) || FORM.contains(&folded.as_str()) || parts.contains(&folded.as_str())
    };
    let mut kept = String::with_capacity(text.len());
    scan_spans(text, ScanOptions::for_redact(grammar, DoubleQuote::Identifier), |span| {
        kept.push_str(match span {
            RawSpan::Word(raw) if is_known(raw) => raw,
            RawSpan::QuotedIdentifier { raw, body, closed: true, .. } if parts.contains(&body) => raw,
            // The masking has already replaced what is in the quotes.
            RawSpan::StringLiteral { raw, .. } => raw,
            RawSpan::Whitespace(raw) | RawSpan::Punct(raw) | RawSpan::Marker(raw) | RawSpan::Placeholder(raw) => raw,
            RawSpan::Semicolon => ";",
            _ => "?",
        });
        true
    });
    DefinitionPayload::from_redacted_text(kept).with_cut(*is_cut)
}

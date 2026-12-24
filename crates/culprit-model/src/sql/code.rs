//! Search a statement for a keyword without finding one in a literal, a comment or a quoted name.

use super::scanner::{RawSpan, ScanOptions, scan_spanned};
use crate::dialect::{GrammarProfile, SqlMode};

/// A statement in which every byte stands where it stands in the original. What any mode of a session reads as a
/// literal is all quotes, and a comment is blank.
pub struct SqlCode {
    /// With its names as they were written. A name in double quotes is a literal in some modes and stays here.
    pub text: String,
    /// In lower case, with nothing between the quotes of a name.
    keywords: String,
    /// False when a literal, a comment or a quoted name can be open at the end. What follows its start is a literal.
    pub complete: bool,
}

impl SqlCode {
    /// The statement from its first word on, to see what it does.
    pub fn keywords(&self) -> &str {
        self.keywords.trim_start()
    }

    pub fn has(&self, word: &str) -> bool {
        self.position(word).is_some()
    }

    /// Where the first `word` is, which is in lower case.
    pub fn position(&self, word: &str) -> Option<usize> {
        self.keywords.match_indices(word).map(|(at, _)| at).find(|&at| self.is_word(at, word))
    }

    /// What follows the first `word`.
    pub fn after(&self, word: &str) -> Option<&str> {
        Some(self.text[self.position(word)? + word.len()..].trim_start())
    }

    /// Where the statement behind a WITH list starts: at the first verb outside the parentheses.
    pub(super) fn behind_with(&self) -> Option<usize> {
        let mut depth = 0i32;
        let mut characters = self.keywords.char_indices();
        let verb = |at| ["select", "insert", "update", "delete", "merge", "values"].iter().any(|v| self.is_word(at, v));
        characters.find_map(|(at, c)| {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            (depth == 0 && verb(at)).then_some(at)
        })
    }

    /// What follows the first FROM that reads from something. `trim(x FROM y)` and `x IS DISTINCT FROM y` don't: a value
    /// can follow theirs.
    pub fn after_from(&self) -> Option<&str> {
        let mut statements = Vec::new();
        for (at, c) in self.keywords.char_indices() {
            match c {
                '(' => {
                    let inner = self.keywords[at + 1..].trim_start();
                    statements.push(["select", "with", "delete"].iter().any(|verb| inner.starts_with(verb)));
                }
                ')' => _ = statements.pop(),
                'f' if statements.last().copied().unwrap_or(true)
                    && self.is_word(at, "from")
                    && !self.keywords[..at].trim_end().ends_with("distinct") =>
                {
                    return Some(self.text[at + "from".len()..].trim_start());
                }
                _ => {}
            }
        }
        None
    }

    fn is_word(&self, at: usize, word: &str) -> bool {
        let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '@' | '#');
        self.keywords[at..].starts_with(word)
            && !self.keywords[..at].ends_with(part)
            && !self.keywords[at + word.len()..].starts_with(part)
    }
}

/// What `find` sees in the start of a statement, or else in more and more of it. A statement can be megabytes long, and
/// nearly each says at the start what it does. A part of one shows nothing that the whole doesn't.
pub fn search_code<T>(text: &str, grammar: &GrammarProfile, find: impl Fn(&SqlCode) -> Option<T>) -> Option<T> {
    let mut length = 4_096;
    loop {
        let part = start_of(text, length);
        let found = find(&code_for_grammar(part, grammar));
        if found.is_some() || part.len() == text.len() {
            return found;
        }
        length *= 4;
    }
}

/// At most `length` bytes of a statement, which end between two words and never inside a name such as `shop . orders`.
fn start_of(text: &str, length: usize) -> &str {
    if text.len() <= length {
        return text;
    }
    let mut end = length;
    while let Some(blank) = text.as_bytes()[..end].iter().rposition(u8::is_ascii_whitespace) {
        let start = text[..blank].trim_end();
        if !start.ends_with('.') && !text[blank..].trim_start().starts_with('.') {
            return start;
        }
        end = start.len();
    }
    ""
}

/// Read a statement in every mode that a session of its engine can have.
pub fn code_for_grammar(text: &str, grammar: &GrammarProfile) -> SqlCode {
    let mut code = text.as_bytes().to_vec();
    let mut keywords = code.clone();
    let mut complete = true;
    // Modes differ only in what they make of a backslash and of a double quote.
    let differs = |a: &SqlMode, b: &SqlMode| {
        (a.backslash != b.backslash && text.contains('\\')) || (a.double_quote != b.double_quote && text.contains('"'))
    };
    for (at, &mode) in grammar.modes.iter().enumerate() {
        if !grammar.modes[..at].iter().all(|earlier| differs(earlier, &mode)) {
            continue;
        }
        scan_spanned(text, ScanOptions::for_statement_mode(grammar, mode), |start, end, span| {
            let (end, fill) = match span {
                _ if !span.is_closed() => {
                    complete = false;
                    (text.len(), b'\'')
                }
                RawSpan::StringLiteral { .. } if text[start..].starts_with('"') => {
                    keywords[start + 1..end - 1].fill(b' ');
                    return true;
                }
                RawSpan::QuotedIdentifier { open, close, .. } => {
                    keywords[start + open.len_utf8()..end - close.len_utf8()].fill(b' ');
                    return true;
                }
                RawSpan::StringLiteral { .. } | RawSpan::DollarString { .. } | RawSpan::Guid(_) => (end, b'\''),
                RawSpan::Whitespace(_)
                | RawSpan::LineComment { .. }
                | RawSpan::OpaqueText(_)
                | RawSpan::BlockComment { .. } => (end, b' '),
                RawSpan::Placeholder(_)
                | RawSpan::Marker(_)
                | RawSpan::Number(_)
                | RawSpan::Word(_)
                | RawSpan::Semicolon
                | RawSpan::Punct(_) => return true,
            };
            code[start..end].fill(fill);
            keywords[start..end].fill(fill);
            span.is_closed()
        });
    }
    // A span starts and ends between characters, so no fill cuts one.
    let text = |bytes| String::from_utf8(bytes).unwrap_or_default();
    SqlCode { text: text(code), keywords: text(keywords).to_ascii_lowercase(), complete }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advice_sql::tests::TEST_GRAMMAR;

    #[test]
    fn a_keyword_is_found_only_in_code() {
        let text = "SELECT 'a from b' /* from c */, \"from\" FROM\n\"Order Details\" WHERE d = 'é";
        let code = code_for_grammar(text, &TEST_GRAMMAR);
        assert_eq!(code.text.len(), text.len());
        assert!(code.keywords().starts_with("select '"));
        assert!(code.after_from().unwrap().starts_with("\"Order Details\" WHERE d = '"), "{}", code.text);
        assert_eq!(code.after("from"), code.after_from());
        assert!(code.has("where") && !code.has("details") && !code.has("é"));
        assert!(!code.complete && code_for_grammar("SELECT 'é'", &TEST_GRAMMAR).complete);
    }
}

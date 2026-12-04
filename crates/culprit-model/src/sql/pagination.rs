//! Extract literal pagination counts using the admitted grammar.

use crate::GrammarProfile;

use super::lexer::{Token, readings_for_grammar};

/// The most rows a LIMIT count is read as: past it the number isn't a page size, and a count taken from a real
/// statement is kept out of redaction only as a statement's shape.
const MAX_LIMIT_ROWS: u64 = 1_000_000_000;

/// The text right after the statement's own LIMIT: the last one outside strings, comments and parentheses (a
/// subquery's LIMIT isn't the statement's), the same in every reading of the text (see `readings_for_grammar`). `None` without
/// one, or for text the lexer can't read.
fn after_limit<'a>(text: &'a str, grammar: &GrammarProfile) -> Option<&'a str> {
    let mut at = None;
    for tokens in readings_for_grammar(text, grammar).ok()? {
        let mut depth = 0i32;
        let mut last = None;
        for t in &tokens {
            match t {
                Token::Punct('(') => depth += 1,
                Token::Punct(')') => depth = (depth - 1).max(0),
                Token::Word(w) if depth == 0 && w.eq_ignore_ascii_case("limit") => {
                    last = Some(w.as_ptr() as usize - text.as_ptr() as usize + w.len());
                }
                _ => {}
            }
        }
        if at.is_some_and(|a| Some(a) != last) {
            return None;
        }
        at = last;
    }
    text.get(at?..)
}

pub fn has_limit_for_grammar(text: &str, grammar: &GrammarProfile) -> bool {
    after_limit(text, grammar).is_some()
}

pub fn offset_count_for_grammar(text: &str, grammar: &GrammarProfile) -> Option<f64> {
    fn literal(rest: &str) -> Option<f64> {
        let rest = rest.trim_start();
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let n = rest.get(..digits)?.parse::<u64>().ok()?;
        let tail = rest.get(digits..)?.trim_start();
        if !tail.is_empty()
            && !tail.starts_with([',', ';', ')'])
            && !["row", "rows", "fetch"].iter().any(|word| {
                tail.get(..word.len()).is_some_and(|s| s.eq_ignore_ascii_case(word))
                    && tail.get(word.len()..).is_some_and(|s| s.chars().next().is_none_or(char::is_whitespace))
            })
        {
            return None;
        }
        (n <= 1_000_000_000).then_some(n as f64)
    }
    let mut agreed = None;
    for tokens in readings_for_grammar(text, grammar).ok()? {
        let mut depth = 0;
        let mut value = None;
        for token in tokens {
            match token {
                Token::Punct('(') => depth += 1,
                Token::Punct(')') => depth = (depth - 1).max(0),
                Token::Word(w) if depth == 0 && w.eq_ignore_ascii_case("offset") => {
                    let end = w.as_ptr() as usize - text.as_ptr() as usize + w.len();
                    value = literal(text.get(end..)?);
                }
                _ => {}
            }
        }
        if value.is_none()
            && grammar.limit_offset_comma
            && let Some(rest) = after_limit(text, grammar)
        {
            let rest = rest.trim_start();
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if rest.get(digits..).is_some_and(|r| r.trim_start().starts_with(',')) {
                value = literal(rest);
            }
        }
        if let Some(previous) = agreed {
            if previous != value {
                return None;
            }
        } else {
            agreed = Some(value);
        }
    }
    agreed.flatten()
}

pub fn limit_count_for_grammar(text: &str, grammar: &GrammarProfile) -> Option<f64> {
    let rest = after_limit(text, grammar)?;
    let number = |s: &str| -> Option<(u64, usize)> {
        let s = s.trim_start_matches([' ', '\t', '\n', '\r']);
        let digits = s.bytes().take_while(u8::is_ascii_digit).count();
        let n = s.get(..digits)?.parse::<u64>().ok()?;
        Some((n, s.len() - digits))
    };
    let (first, left) = number(rest)?;
    let after_first = &rest[rest.len() - left..];
    // `LIMIT offset, count`: the count is the second number.
    let (count, left) = match after_first.trim_start().strip_prefix(',') {
        Some(second) => number(second)?,
        None => (first, left),
    };
    let tail = &rest[rest.len() - left..];
    let ends = tail.chars().next().is_none_or(|c| c.is_ascii_whitespace() || matches!(c, ';' | ')'));
    (ends && (1..=MAX_LIMIT_ROWS).contains(&count)).then_some(count as f64)
}

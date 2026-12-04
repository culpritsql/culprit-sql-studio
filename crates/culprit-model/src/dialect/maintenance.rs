//! Pure predicates over tokens already produced by the caller's lexer.

use crate::{Error, SqlToken as Token};

pub fn word(tokens: &[Token<'_>], at: usize, value: &str) -> bool {
    matches!(tokens.get(at), Some(Token::Word(word)) if word.eq_ignore_ascii_case(value))
}

pub fn name_end(tokens: &[Token<'_>], at: usize) -> Option<usize> {
    let identifier = |token: Option<&Token<'_>>| {
        matches!(token, Some(Token::Word(name)) if !name.starts_with('@')) || matches!(token, Some(Token::Quoted(_, _)))
    };
    if !identifier(tokens.get(at)) {
        return None;
    }
    let mut at = at + 1;
    while tokens.get(at) == Some(&Token::Punct('.')) {
        if !identifier(tokens.get(at + 1)) {
            return None;
        }
        at += 2;
    }
    Some(at)
}

pub fn group_end(tokens: &[Token<'_>], start: usize) -> Option<usize> {
    if tokens.get(start) != Some(&Token::Punct('(')) {
        return None;
    }
    let mut depth = 0usize;
    for (at, token) in tokens.iter().enumerate().skip(start) {
        match token {
            Token::Punct('(') => depth += 1,
            Token::Punct(')') => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            _ => {}
        }
    }
    None
}

pub fn invalid() -> Error {
    Error::invalid(crate::t!("collection.invalid_source"))
}

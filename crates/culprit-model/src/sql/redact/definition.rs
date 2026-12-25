//! The beginning of a CREATE, ALTER or DROP: the words in front of the kind of the object, and for an object with a body
//! its name. The body is hidden.

use super::{
    MultiModeScanner, PeekNonTrivia, RawStep, RedactLimit, StmtItem, Token, TokenKind, match_token_sequence,
    push_value_token, update_line_start,
};
use crate::dialect::GrammarProfile;
use std::ops::Range;

/// The words between the verb and the kind of the object. Each place is one in the scanner's buffer.
pub(super) struct Modifiers {
    pub(super) end: usize,
    /// The values among them, such as the account in `DEFINER = 'ada'@'%'`.
    values: Vec<Range<usize>>,
}

pub(super) fn modifiers(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
) -> Result<Modifiers, RedactLimit> {
    let mut found = Modifiers { end: 1, values: Vec::new() };
    for _ in 0..8 {
        let Some((end, has_value)) = modifier_at(scanner, grammar, found.end)? else { break };
        found.end = end;
        if has_value {
            let Some(value) = value_at(scanner, end)? else { break };
            found.end = value.end;
            found.values.push(value);
        }
    }
    Ok(found)
}

fn modifier_at(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
    at: usize,
) -> Result<Option<(usize, bool)>, RedactLimit> {
    for modifier in grammar.redact_ddl_modifiers {
        let words: Vec<_> = modifier.split(' ').collect();
        if let Some(end) = match_token_sequence(scanner, at, &words)? {
            return Ok(Some((end, modifier.ends_with('='))));
        }
    }
    Ok(None)
}

/// A value ends at the next blank, as in `'ada'@'%'`.
fn value_at(scanner: &mut MultiModeScanner<'_, '_>, from: usize) -> Result<Option<Range<usize>>, RedactLimit> {
    let PeekNonTrivia::Token { buf_idx: start, tok } = scanner.peek_non_trivia_from(from, 0)? else { return Ok(None) };
    if matches!(tok.kind, TokenKind::Semicolon) {
        return Ok(None);
    }
    let mut end = start + 1;
    while let RawStep::Token(tok) = scanner.peek(end)?
        && !tok.kind.is_trivia()
        && !matches!(tok.kind, TokenKind::Semicolon)
    {
        end += 1;
    }
    Ok(Some(start..end))
}

/// The kind of an object with a body, and where the word for it ends.
pub(super) fn routine_kind_at(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
    at: usize,
) -> Result<Option<(&'static str, usize)>, RedactLimit> {
    for &kind in grammar.redact_routine_kinds {
        if let Some(end) = match_token_sequence(scanner, at, &[kind])? {
            return Ok(Some((kind, end)));
        }
    }
    Ok(None)
}

impl Modifiers {
    /// Writes everything from the verb up to `end`, which is behind the kind of the object.
    pub(super) fn write<'a>(
        &self,
        scanner: &mut MultiModeScanner<'a, '_>,
        end: usize,
        items: &mut Vec<StmtItem<'a>>,
        line_start: &mut bool,
    ) -> Result<(), RedactLimit> {
        for at in 0..end {
            match self.values.iter().find(|value| value.contains(&at)) {
                None => write(scanner, 1, items, line_start)?,
                Some(value) => {
                    let _ = scanner.pop()?;
                    if value.start == at {
                        items.push(StmtItem::Ellipsis);
                    }
                }
            }
        }
        Ok(())
    }
}

/// Writes the name of an object with a body, and the table of a trigger. The rest of the statement is left.
pub(super) fn write_name<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    kind: &str,
    items: &mut Vec<StmtItem<'a>>,
    line_start: &mut bool,
) -> Result<(), RedactLimit> {
    for condition in [&["IF", "NOT", "EXISTS"][..], &["IF", "EXISTS"]] {
        if let Some(end) = match_token_sequence(scanner, 0, condition)? {
            write(scanner, end, items, line_start)?;
        }
    }
    if let Some(end) = name_at(scanner, 0)? {
        write(scanner, end, items, line_start)?;
        if kind == "TRIGGER"
            && let Some(table) = table_of_trigger(scanner)?
        {
            write(scanner, table, items, line_start)?;
        }
    }
    items.push(StmtItem::Trivia(" "));
    Ok(())
}

/// Where a name with its database and schema ends.
fn name_at(scanner: &mut MultiModeScanner<'_, '_>, from: usize) -> Result<Option<usize>, RedactLimit> {
    let mut at = from;
    loop {
        match scanner.peek_non_trivia_from(at, 0)? {
            PeekNonTrivia::Token { buf_idx, tok } if is_name(tok.kind) => at = buf_idx + 1,
            _ => return Ok(None),
        }
        let name = at;
        while let Some(end) = match_token_sequence(scanner, at, &["."])? {
            at = end;
        }
        if at == name {
            return Ok(Some(at));
        }
    }
}

/// Where the table ends in `AFTER INSERT OR UPDATE OF total, note ON app.orders`. Only words and names of columns can
/// stand before the ON.
fn table_of_trigger(scanner: &mut MultiModeScanner<'_, '_>) -> Result<Option<usize>, RedactLimit> {
    let mut at = 0;
    loop {
        if let Some(on) = match_token_sequence(scanner, at, &["ON"])? {
            return name_at(scanner, on);
        }
        match scanner.peek_non_trivia_from(at, 0)? {
            PeekNonTrivia::Token { buf_idx, tok } if is_name(tok.kind) || matches!(tok.kind, TokenKind::Punct(",")) => {
                at = buf_idx + 1;
            }
            _ => return Ok(None),
        }
    }
}

fn is_name(kind: TokenKind<'_>) -> bool {
    matches!(kind, TokenKind::Word(_) | TokenKind::QuotedIdentifier(_) | TokenKind::AmbiguousDoubleQuote(_))
}

/// Writes the next tokens, among which a word in double quotes is a name.
fn write<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    count: usize,
    items: &mut Vec<StmtItem<'a>>,
    line_start: &mut bool,
) -> Result<(), RedactLimit> {
    for _ in 0..count {
        let RawStep::Token(Token { kind }) = scanner.pop()? else { break };
        update_line_start(kind, line_start);
        match kind {
            TokenKind::AmbiguousDoubleQuote(raw) => items.push(StmtItem::QuotedIdent(raw)),
            kind => push_value_token(kind, false, false, items),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

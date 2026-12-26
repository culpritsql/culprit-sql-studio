//! The calls and clauses that only their engine can read, as [`OwnSyntax`] describes them. The engine says what each
//! token is, and here it's written down. A literal and a number stay hidden, unless the engine knows them itself.

use super::{
    CutMode, MultiModeScanner, RawStep, RedactLimit, StmtItem, TemplateOutcome, Token, TokenKind, flush_statement,
    is_batch_terminator_at, push_value_token, run_statements, update_line_start,
};
use crate::dialect::{GrammarProfile, ReadSyntax, SyntaxPart, SyntaxToken};

/// The call that begins at the next token of the scanner, which still has all of them afterwards.
pub(super) fn read(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
    line_start: bool,
    first_in_batch: bool,
) -> Result<Option<ReadSyntax>, RedactLimit> {
    let Some(syntax) = grammar.own_syntax else { return Ok(None) };
    let mut tokens = Tokens { scanner, grammar, at: 0, line_start, limit: None };
    let call = syntax.procedure_call(&mut tokens, first_in_batch);
    tokens.limit.map_or(Ok(call), Err)
}

/// The clause that begins at the next token of the scanner, which still has all of them afterwards.
pub(super) fn read_clause(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
    line_start: bool,
) -> Result<Option<ReadSyntax>, RedactLimit> {
    let Some(syntax) = grammar.own_syntax else { return Ok(None) };
    let mut tokens = Tokens { scanner, grammar, at: 0, line_start, limit: None };
    let clause = syntax.clause(&mut tokens);
    tokens.limit.map_or(Ok(clause), Err)
}

/// Takes the tokens of a clause from the scanner. With an outcome if the rest of the statement has to be hidden.
pub(super) fn take_clause<'a>(
    clause: ReadSyntax,
    scanner: &mut MultiModeScanner<'a, '_>,
    items: &mut Vec<StmtItem<'a>>,
    line_start: &mut bool,
) -> Result<Option<TemplateOutcome<'a>>, RedactLimit> {
    for part in clause.parts {
        let Some(kind) = next_token(scanner, items, line_start)? else { return Ok(Some(TemplateOutcome::Withhold)) };
        push(part, kind, items);
    }
    if clause.complete { Ok(None) } else { cut(scanner, items).map(Some) }
}

/// The next token that isn't white space or a comment. Those go to the items.
fn next_token<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    items: &mut Vec<StmtItem<'a>>,
    line_start: &mut bool,
) -> Result<Option<TokenKind<'a>>, RedactLimit> {
    loop {
        let RawStep::Token(Token { kind }) = scanner.pop()? else { return Ok(None) };
        update_line_start(kind, line_start);
        if !kind.is_trivia() {
            return Ok(Some(kind));
        }
        push_value_token(kind, false, false, items);
    }
}

fn push<'a>(part: SyntaxPart, kind: TokenKind<'a>, items: &mut Vec<StmtItem<'a>>) {
    match (part, kind) {
        (SyntaxPart::Known, TokenKind::MaskedValue(raw) | TokenKind::StringLiteral { raw, .. }) => {
            items.push(StmtItem::Raw(raw));
        }
        (SyntaxPart::Shown | SyntaxPart::Known, TokenKind::AmbiguousDoubleQuote(raw)) => {
            items.push(StmtItem::QuotedIdent(raw));
        }
        (SyntaxPart::Shown | SyntaxPart::Known, _) => push_value_token(kind, false, false, items),
        (_, TokenKind::Word(_) | TokenKind::Marker(_) | TokenKind::MaskedValue(_)) => items.push(StmtItem::Raw("?")),
        _ => items.push(StmtItem::Raw("'?'")),
    }
}

/// Hides the rest of the statement.
fn cut<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    items: &mut Vec<StmtItem<'a>>,
) -> Result<TemplateOutcome<'a>, RedactLimit> {
    // A text that is hidden already keeps its form, as in `RUN (…`.
    if !matches!(scanner.peek(0)?, RawStep::Token(Token { kind: TokenKind::Punct("…") })) {
        items.push(StmtItem::Trivia(" "));
    }
    Ok(TemplateOutcome::CutClause(CutMode::ToTerminator))
}

/// The tokens up to the end of the statement, as far as a mark shows it.
struct Tokens<'s, 'a, 'g> {
    scanner: &'s mut MultiModeScanner<'a, 'g>,
    grammar: &'s GrammarProfile,
    at: usize,
    line_start: bool,
    limit: Option<RedactLimit>,
}

impl<'a> Tokens<'_, 'a, '_> {
    fn step(&mut self) -> Result<Option<SyntaxToken<'a>>, RedactLimit> {
        loop {
            if is_batch_terminator_at(self.scanner, self.grammar, self.at, self.line_start)? {
                return Ok(None);
            }
            let RawStep::Token(Token { kind }) = self.scanner.peek(self.at)? else { return Ok(None) };
            let token = match kind {
                TokenKind::Whitespace(_) | TokenKind::LineComment(_) | TokenKind::BlockComment => None,
                TokenKind::Semicolon => return Ok(None),
                TokenKind::Word(word) => Some(SyntaxToken::Word(word)),
                TokenKind::QuotedIdentifier(raw) | TokenKind::AmbiguousDoubleQuote(raw) => {
                    Some(SyntaxToken::Quoted(raw))
                }
                TokenKind::Marker(name) => Some(SyntaxToken::Parameter(name)),
                TokenKind::StringLiteral { raw, .. } => Some(SyntaxToken::Literal(raw)),
                TokenKind::MaskedValue(raw) => Some(SyntaxToken::Value(raw)),
                TokenKind::Punct(mark) => Some(SyntaxToken::Mark(mark)),
            };
            self.at += 1;
            update_line_start(kind, &mut self.line_start);
            if token.is_some() {
                return Ok(token);
            }
        }
    }
}

impl<'a> Iterator for Tokens<'_, 'a, '_> {
    type Item = SyntaxToken<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        self.step().unwrap_or_else(|limit| {
            self.limit = Some(limit);
            None
        })
    }
}

/// Where the statement of a call is written to.
pub(super) struct Writer<'g, 'n, 'o> {
    pub(super) grammar: &'g GrammarProfile,
    pub(super) is_name: &'n dyn Fn(&str) -> bool,
    /// Whether the text is itself the literal of a call, whose own literals stay hidden.
    pub(super) opened: bool,
    pub(super) out: &'o mut String,
}

impl Writer<'_, '_, '_> {
    /// Takes the tokens of the call from the scanner. A literal that is opened is written at once with what stands before
    /// it, because its text isn't a part of the input.
    pub(super) fn write<'a>(
        self,
        call: ReadSyntax,
        scanner: &mut MultiModeScanner<'a, '_>,
        items: &mut Vec<StmtItem<'a>>,
        line_start: &mut bool,
    ) -> Result<TemplateOutcome<'a>, RedactLimit> {
        for part in call.parts {
            let Some(kind) = next_token(scanner, items, line_start)? else { return Ok(TemplateOutcome::Withhold) };
            let opened = match (part, kind) {
                (SyntaxPart::Statement, TokenKind::StringLiteral { raw, .. }) => self.statement(raw),
                (SyntaxPart::Declaration, TokenKind::StringLiteral { raw, .. }) => self.declaration(raw),
                _ => None,
            };
            if let Some(text) = opened {
                flush_statement(items, self.grammar, self.is_name, self.out);
                items.clear();
                self.out.push_str(&text);
                continue;
            }
            push(part, kind, items);
        }
        if call.complete { Ok(TemplateOutcome::ImplicitBoundary) } else { cut(scanner, items) }
    }

    /// The statement in a literal, without its values.
    fn statement(&self, raw: &str) -> Option<String> {
        // A `?` was a hidden text already.
        let (prefix, text) = quoted(raw).filter(|(_, text)| !self.opened && text != "?")?;
        let shown = run_statements(&text, self.grammar, self.is_name, true).ok()?.out;
        Some(format!("{prefix}'{}'", shown.replace('\'', "''")))
    }

    fn declaration(&self, raw: &str) -> Option<String> {
        let (_, text) = quoted(raw)?;
        self.grammar.shown_parameters(&text).map(|_| raw.to_owned())
    }
}

/// What stands before the quotes of a literal, and its text. `None` for a literal with other quotes, and for one with a
/// backslash, which can stand for something else.
fn quoted(raw: &str) -> Option<(&str, String)> {
    let (prefix, rest) = raw.split_once('\'')?;
    let text = rest.strip_suffix('\'').filter(|text| !text.contains('\\'))?;
    Some((prefix, text.replace("''", "'")))
}

#[cfg(test)]
mod tests;

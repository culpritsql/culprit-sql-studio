//! How T-SQL calls a procedure and declares the parameters of a statement.
//!
//! `EXECUTE @result = shop.dbo.close_day 5, @note = N'late', @done = @done OUTPUT` has no brackets around its arguments,
//! and a word without quotes is a text among them. `EXECUTE ('...')` and `sp_executesql` run the text that they get.

use culprit_model::dialect::{OwnSyntax, ReadSyntax, SyntaxPart, SyntaxToken};
use std::iter::Peekable;

pub(crate) struct TransactSql;

impl OwnSyntax for TransactSql {
    fn declares_parameters(&self, text: &str) -> bool {
        crate::parameter_list::declares_parameters(text)
    }

    /// The first statement of a batch can be a call without `EXECUTE`. A single word can be anything, so such a call
    /// needs a second one, and nothing may stand in it that no call has.
    fn procedure_call<'a>(
        &self,
        tokens: &mut dyn Iterator<Item = SyntaxToken<'a>>,
        first_in_batch: bool,
    ) -> Option<ReadSyntax> {
        let mut reader = Reader { tokens: tokens.peekable(), parts: Vec::new() };
        let led = reader.takes_word(&["EXEC", "EXECUTE"]);
        let another = match reader.tokens.peek()? {
            // `EXECUTE AS USER = 'x'` goes on as somebody else.
            SyntaxToken::Word(word) if led => word.eq_ignore_ascii_case("AS"),
            SyntaxToken::Word(word) => begins_statement(word),
            SyntaxToken::Quoted(_) => false,
            _ => !led,
        };
        if another || !led && !first_in_batch {
            return None;
        }
        reader.read(led);
        let complete = reader.is_complete();
        (led || complete && reader.parts.len() > 1).then_some(ReadSyntax { parts: reader.parts, complete })
    }

    fn clause<'a>(&self, tokens: &mut dyn Iterator<Item = SyntaxToken<'a>>) -> Option<ReadSyntax> {
        crate::hints::read(tokens)
    }
}

/// The first argument of `sp_executesql` is the statement, and the second declares its parameters. With another name in
/// front, it's the value of one of them.
const TEXTS: [(SyntaxPart, &[&str]); 2] =
    [(SyntaxPart::Statement, &["@stmt", "@statement"]), (SyntaxPart::Declaration, &["@params", "@parameters"])];

fn is_one_of(word: &str, words: &[&str]) -> bool {
    words.iter().any(|one| one.eq_ignore_ascii_case(word))
}

fn begins_statement(word: &str) -> bool {
    is_one_of(word, crate::filter_grammar().redact_implicit_boundary_words)
}

struct Reader<'t, 'a> {
    tokens: Peekable<&'t mut dyn Iterator<Item = SyntaxToken<'a>>>,
    parts: Vec<SyntaxPart>,
}

impl Reader<'_, '_> {
    /// Takes as much as a call can have. What it leaves is something else.
    fn read(&mut self, led: bool) {
        if led && self.takes("(") {
            return self.text_in_brackets();
        }
        // The variable gets the result of the procedure, or holds its name.
        if led && self.takes_parameter() && !self.takes("=") {
            return self.arguments(false);
        }
        if let Some(runs_text) = self.name() {
            self.arguments(runs_text);
        }
    }

    /// Takes the name with its database and schema, and says whether this procedure runs the text that it gets.
    fn name(&mut self) -> Option<bool> {
        loop {
            let runs_text = match self.tokens.peek()? {
                SyntaxToken::Word(name) => name.eq_ignore_ascii_case("sp_executesql"),
                SyntaxToken::Quoted(name) => name[1..name.len() - 1].eq_ignore_ascii_case("sp_executesql"),
                _ => return None,
            };
            self.take(SyntaxPart::Shown);
            if !self.takes(".") {
                return Some(runs_text);
            }
            while self.takes(".") {}
        }
    }

    fn arguments(&mut self, runs_text: bool) {
        let mut texts = TEXTS.iter().filter(|_| runs_text);
        loop {
            let text = match (texts.next(), self.tokens.peek()) {
                (Some((_, names)), Some(SyntaxToken::Parameter(name))) if !is_one_of(name, names) => SyntaxPart::Value,
                (Some((text, _)), _) => *text,
                (None, _) => SyntaxPart::Value,
            };
            let done = if self.takes_parameter() { !self.takes("=") || self.value(text) } else { self.value(text) };
            if !done {
                return;
            }
            self.takes_word(&["OUTPUT", "OUT"]);
            if !self.takes(",") {
                return;
            }
        }
    }

    fn value(&mut self, text: SyntaxPart) -> bool {
        let signed = self.takes("-") || self.takes("+");
        let part = match self.tokens.peek() {
            Some(SyntaxToken::Value(_)) => SyntaxPart::Value,
            Some(SyntaxToken::Parameter(_)) => SyntaxPart::Shown,
            Some(SyntaxToken::Literal(_)) if !signed => text,
            Some(SyntaxToken::Quoted(_)) if !signed => SyntaxPart::Value,
            Some(SyntaxToken::Word(word)) if !signed && !begins_statement(word) => {
                if word.eq_ignore_ascii_case("DEFAULT") { SyntaxPart::Shown } else { SyntaxPart::Value }
            }
            _ => return false,
        };
        self.take(part);
        true
    }

    /// `('a statement' + @and + 'more of it')`. Only a literal at the beginning begins as a statement does. Another one
    /// can begin in the middle of a value.
    fn text_in_brackets(&mut self) {
        let mut text = SyntaxPart::Statement;
        loop {
            match self.tokens.peek() {
                Some(SyntaxToken::Literal(_)) => self.take(text),
                Some(SyntaxToken::Value(_)) => self.take(SyntaxPart::Value),
                Some(SyntaxToken::Parameter(_) | SyntaxToken::Mark("+" | ",")) => self.take(SyntaxPart::Shown),
                _ => break,
            }
            text = SyntaxPart::Value;
        }
        self.takes(")");
        // `AT server` goes on behind the bracket. The other server can have another language, in which a value looks like a
        // name here.
        if !self.is_complete() {
            for part in self.parts.iter_mut().filter(|part| matches!(part, SyntaxPart::Statement)) {
                *part = SyntaxPart::Value;
            }
        }
    }

    /// Whether nothing or another statement follows.
    fn is_complete(&mut self) -> bool {
        match self.tokens.peek() {
            None => true,
            Some(SyntaxToken::Word(word)) => begins_statement(word),
            Some(_) => false,
        }
    }

    fn takes_parameter(&mut self) -> bool {
        self.takes_if(|token| matches!(token, SyntaxToken::Parameter(_)))
    }

    fn takes(&mut self, mark: &str) -> bool {
        self.takes_if(|token| matches!(token, SyntaxToken::Mark(found) if found == mark))
    }

    fn takes_word(&mut self, words: &[&str]) -> bool {
        self.takes_if(|token| matches!(token, SyntaxToken::Word(word) if is_one_of(word, words)))
    }

    fn takes_if(&mut self, expected: impl Fn(SyntaxToken<'_>) -> bool) -> bool {
        let found = self.tokens.peek().is_some_and(|token| expected(*token));
        if found {
            self.take(SyntaxPart::Shown);
        }
        found
    }

    fn take(&mut self, part: SyntaxPart) {
        self.tokens.next();
        self.parts.push(part);
    }
}

#[cfg(test)]
pub(crate) mod tests;

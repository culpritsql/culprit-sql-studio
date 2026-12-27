//! What the masking asks an engine about the statements that only the engine can read.

/// How an engine calls a procedure and declares the parameters of a statement, where it isn't as in `CALL close_day(1)`,
/// and what a clause says that only this engine has.
pub trait OwnSyntax: Sync {
    /// Whether a whole text is the parameters of a statement as this engine declares them, with names and types only.
    fn declares_parameters(&self, text: &str) -> bool;

    /// What each token of a call is, if a call begins here. `None` for any other statement. The tokens end with the
    /// statement where a mark ends it. Where another statement can follow without one, the engine has to notice it.
    fn procedure_call<'a>(
        &self,
        tokens: &mut dyn Iterator<Item = SyntaxToken<'a>>,
        first_in_batch: bool,
    ) -> Option<ReadSyntax>;

    /// What each token of a clause is, if one begins here in a statement that the masking reads itself. `None` for any
    /// other word.
    fn clause<'a>(&self, tokens: &mut dyn Iterator<Item = SyntaxToken<'a>>) -> Option<ReadSyntax>;
}

/// A token of such a call or clause. White space and comments are left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyntaxToken<'a> {
    Word(&'a str),
    /// With its quotes. The engine decides whether it's a name or a text.
    Quoted(&'a str),
    /// A parameter or a variable, such as `@day`, or `?`.
    Parameter(&'a str),
    /// A text, with its quotes.
    Literal(&'a str),
    /// A number, or another value without quotes.
    Value(&'a str),
    Mark(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyntaxPart {
    /// A name, a mark or a word of the language.
    Shown,
    /// A number or a text of the language, such as the 4 in `MAXDOP 4`. It's shown as it stands, so the engine says this
    /// only of what it knows itself. Of a word or a mark it means the same as `Shown`.
    Known,
    Value,
    /// A literal that begins as a statement does. It's shown without its values.
    Statement,
    /// A literal with the parameters of that statement.
    Declaration,
}

/// What the tokens are that the engine read, in their order.
#[derive(Debug, PartialEq, Eq)]
pub struct ReadSyntax {
    pub parts: Vec<SyntaxPart>,
    /// Whether the engine read the call or the clause to its end, and nothing follows a call but another statement.
    /// Otherwise the rest of the statement is hidden.
    pub complete: bool,
}

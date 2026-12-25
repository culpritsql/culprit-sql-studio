//! What the masking asks an engine about the call of a procedure.

/// How an engine calls a procedure and declares the parameters of a statement, where it isn't as in `CALL close_day(1)`.
pub trait CallSyntax: Sync {
    /// Whether a whole text is the parameters of a statement as this engine declares them, with names and types only.
    fn declares_parameters(&self, text: &str) -> bool;

    /// What each token of a call is, if a call begins here. `None` for any other statement. The tokens end with the
    /// statement where a mark ends it. Where another statement can follow without one, the engine has to notice it.
    fn procedure_call<'a>(
        &self,
        tokens: &mut dyn Iterator<Item = CallToken<'a>>,
        first_in_batch: bool,
    ) -> Option<ProcedureCall>;
}

/// A token of a call. White space and comments are left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallToken<'a> {
    Word(&'a str),
    /// With its quotes. The engine decides whether it's a name or a text.
    Quoted(&'a str),
    /// A parameter or a variable, such as `@day`, or `?`.
    Parameter(&'a str),
    /// A text in quotes. What it says stays with the masking.
    Literal,
    /// A number, or another value without quotes.
    Value,
    Mark(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallPart {
    /// A name, a mark or a word of the language.
    Shown,
    Value,
    /// A literal that begins as a statement does. It's shown without its values.
    Statement,
    /// A literal with the parameters of that statement.
    Declaration,
}

/// What the first tokens of a statement are, in their order.
#[derive(Debug, PartialEq, Eq)]
pub struct ProcedureCall {
    pub parts: Vec<CallPart>,
    /// Whether nothing or another statement follows. Otherwise the rest of the statement is hidden.
    pub complete: bool,
}

//! What the masking asks an engine about the call of a procedure.

/// How an engine declares the parameters of a statement.
pub trait CallSyntax: Sync {
    /// Whether a whole text is the parameters of a statement as this engine declares them, with names and types only.
    fn declares_parameters(&self, text: &str) -> bool;
}

//! The original request joining a SQL Server row stays in the host activity graph.
use culprit_model::{ActivityKey, ActivityScopeBasis, NativeIdentity, dialect::GrammarProfile};

pub trait RequestObservation {
    fn is_valid(&self) -> bool;
    fn key(&self) -> &ActivityKey;
    fn scope(&self) -> ActivityScopeBasis;
    fn has_statement(&self) -> bool;
    fn statement_identity(&self) -> Option<&NativeIdentity>;
    fn fits_database(&self, database: &str) -> bool;
    fn redact_for_grammar(&mut self, grammar: &GrammarProfile);
}

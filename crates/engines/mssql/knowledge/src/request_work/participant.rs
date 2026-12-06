//! Evidence shared by the SQL Server participant and its published activity observation.
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeIdentity, dialect::GrammarProfile, plan::DefinitionPayload,
};

pub trait RequestObservation {
    fn is_valid(&self) -> bool;
    fn key(&self) -> &ActivityKey;
    fn scope(&self) -> ActivityScopeBasis;
    fn statement(&self) -> &DefinitionPayload;

    fn has_statement(&self) -> bool {
        self.statement().is_available()
    }
    fn statement_identity(&self) -> Option<&NativeIdentity>;
    fn fits_database(&self, database: &str) -> bool;
    fn redact_for_grammar(&mut self, grammar: &GrammarProfile);
}

impl RequestObservation for crate::activity::MssqlActivityPoint {
    fn is_valid(&self) -> bool {
        culprit_protocol::activity::ActivityFrameParticipant::is_valid(self)
    }
    fn key(&self) -> &ActivityKey {
        &self.key
    }
    fn scope(&self) -> ActivityScopeBasis {
        self.scope
    }
    fn statement(&self) -> &DefinitionPayload {
        &self.statement
    }
    fn statement_identity(&self) -> Option<&NativeIdentity> {
        self.statement_identity.as_ref()
    }
    fn fits_database(&self, database: &str) -> bool {
        self.scope != ActivityScopeBasis::RequestDatabase
            || self.database.as_deref().is_none_or(|observed| observed == database)
    }
    fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        if let DefinitionPayload::Available { text, .. } = &self.statement {
            self.statement = DefinitionPayload::sql_with_grammar(text, grammar);
        }
    }
}

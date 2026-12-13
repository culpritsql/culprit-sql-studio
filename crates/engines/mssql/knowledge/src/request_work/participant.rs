//! Evidence shared by the SQL Server participant and its published activity observation.
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeIdentity, dialect::GrammarProfile, plan::DefinitionPayload,
};

use culprit_protocol::activity::{ActivityLock, ActivityPoint, ActivitySessionContext, NativeSessionDetails};

/// The captured and live participants share one structural and owner check.
pub type RequestPoint<N, L> = ActivityPoint<Option<Box<ActivitySessionContext<N>>>, L>;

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
    fn has_established_session(&self) -> bool;
}

impl<N: NativeSessionDetails, L: ActivityLock> RequestObservation for RequestPoint<N, L> {
    fn is_valid(&self) -> bool {
        self.is_valid()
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
        self.database_context_is_consistent(database)
    }
    fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        self.redact_for_grammar(grammar);
    }
    fn has_established_session(&self) -> bool {
        self.has_session_generation_authority_for_profile(&culprit_mssql_portable::PROFILE)
    }
}

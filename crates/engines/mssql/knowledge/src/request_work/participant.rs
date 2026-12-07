//! Evidence shared by the SQL Server participant and its published activity observation.
use crate::activity::session_context::MssqlSessionContext;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeIdentity, dialect::GrammarProfile, identity::SessionLifecycle,
    plan::DefinitionPayload,
};

/// Native SQL Server session context carried by a request observation for owner-enforced generation authority.
pub enum MssqlSessionContextRef<'a> {
    /// Session context or native SQL Server details were absent.
    Absent { lifecycle: Option<SessionLifecycle> },
    /// Captured SQL Server native session details.
    Native { lifecycle: SessionLifecycle, details: &'a MssqlSessionContext },
    /// Native session details belong to another engine and never establish SQL Server authority.
    ForeignEngine,
}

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
    fn mssql_session_context(&self) -> MssqlSessionContextRef<'_>;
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
        culprit_protocol::request_work::redact_request_statement(&mut self.statement, grammar);
    }
    fn mssql_session_context(&self) -> MssqlSessionContextRef<'_> {
        match self.session.as_deref() {
            None => MssqlSessionContextRef::Absent { lifecycle: None },
            Some(context) => match context.native.as_deref() {
                Some(details) => MssqlSessionContextRef::Native { lifecycle: context.lifecycle, details },
                None => MssqlSessionContextRef::Absent { lifecycle: Some(context.lifecycle) },
            },
        }
    }
}

//! Deterministic in-memory credential fixture for offline notification sink unit tests.
use crate::{AlertedStatement, CaseStatement};
use culprit_auth::{BearerTokenProvider, CredentialResolver, DatabaseTokenProvider, PasswordCredential};
use culprit_model::{
    Error, Result, Secret,
    derived_diagnosis::{AnsweredStatementKind, DerivedAttributionStatus},
};
use std::{collections::BTreeMap, sync::Arc};

/// The statement of a case that has proven it.
pub fn responsible(sql: &str) -> AlertedStatement {
    AlertedStatement::Case(CaseStatement {
        sql: sql.into(),
        kind: AnsweredStatementKind::Responsible,
        status: DerivedAttributionStatus::StatementConfirmed,
    })
}

/// In-memory `CredentialResolver` serving static fixture secrets by profile name.
#[derive(Default)]
pub struct StaticSecretCredentials {
    entries: BTreeMap<String, String>,
}

impl StaticSecretCredentials {
    pub fn single(profile: impl Into<String>, value: impl Into<String>) -> Self {
        let mut entries = BTreeMap::new();
        entries.insert(profile.into(), value.into());
        Self { entries }
    }

    pub fn with(mut self, profile: impl Into<String>, value: impl Into<String>) -> Self {
        self.entries.insert(profile.into(), value.into());
        self
    }
}

impl CredentialResolver for StaticSecretCredentials {
    fn bearer(&self, _profile: &str) -> Result<Arc<dyn BearerTokenProvider>> {
        Err(Error::invalid("unsupported"))
    }

    fn database(&self, _profile: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
        Err(Error::invalid("unsupported"))
    }

    fn validate_password(&self, profile: &str) -> Result<()> {
        self.entries.contains_key(profile).then_some(()).ok_or_else(|| Error::invalid("missing"))
    }

    fn password(&self, profile: &str) -> Result<PasswordCredential> {
        let value = self.entries.get(profile).ok_or_else(|| Error::invalid("missing"))?;
        Ok(PasswordCredential { username: profile.to_owned(), password: Secret::from(value.as_str()) })
    }

    fn validate_secret(&self, profile: &str) -> Result<()> {
        self.validate_password(profile)
    }

    fn secret(&self, profile: &str) -> Result<Secret> {
        let value = self.entries.get(profile).ok_or_else(|| Error::invalid("missing"))?;
        Ok(Secret::from(value.as_str()))
    }
}

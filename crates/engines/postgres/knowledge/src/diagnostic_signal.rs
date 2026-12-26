//! The transaction metadata mechanism is recorded by the PostgreSQL activity reader.
use crate::transaction_metadata::TransactionMetadataWait;
use culprit_check_kit::{
    incident_limit::{IncidentLimit, Trouble, WaitLimit},
    own_signals::{GeneralQuestion, OwnSignal, SignalName},
};
use culprit_model::{ActivityKey, ActivityScopeBasis, NativeIdentity};
use culprit_protocol::activity::ActivityPoint;
use culprit_protocol::blocking::Contended;
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use culprit_protocol::diagnostic_scope::DiagnosticScope;
use culprit_protocol::own_focus::SeenByRead;
use culprit_protocol::recipes::Trigger;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PostgresDiagnosticSignal {
    TransactionMetadataWait {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
        mechanism: TransactionMetadataWait,
    },
}

impl PostgresDiagnosticSignal {
    pub(crate) fn observed_wait<S, L>(point: &ActivityPoint<S, L>) -> Option<TransactionMetadataWait> {
        if !matches!(point.scope, ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::SessionDatabase) {
            return None;
        }
        TransactionMetadataWait::from_class(point.request_wait()?.class?)
    }

    pub fn request<S, L>(point: &ActivityPoint<S, L>) -> Option<Self> {
        let mechanism = Self::observed_wait(point)?;
        Some(Self::TransactionMetadataWait {
            key: point.key.clone(),
            statement_identity: point.statement_identity.clone(),
            mechanism,
        })
    }

    pub(crate) fn metadata_participant(&self) -> Option<(&ActivityKey, &NativeIdentity, TransactionMetadataWait)> {
        let Self::TransactionMetadataWait { key, statement_identity, mechanism } = self;
        Some((key, statement_identity.as_ref()?, *mechanism))
    }
}

impl OwnSignal for PostgresDiagnosticSignal {
    fn is_valid(&self) -> bool {
        let Self::TransactionMetadataWait { key, statement_identity, .. } = self;
        key.is_valid() && key.request.is_some() && statement_identity.as_ref().is_none_or(NativeIdentity::is_valid)
    }

    fn activity_key(&self) -> &ActivityKey {
        let Self::TransactionMetadataWait { key, .. } = self;
        key
    }

    fn general_question(&self) -> GeneralQuestion {
        let Self::TransactionMetadataWait { .. } = self;
        GeneralQuestion::Nothing
    }

    /// The poll itself shows the wait.
    fn seen_by_read(&self) -> Option<SeenByRead<'_>> {
        let Self::TransactionMetadataWait { .. } = self;
        None
    }

    fn fits_scope<Source>(&self, _: &DiagnosticScope<Source>) -> bool {
        let Self::TransactionMetadataWait { .. } = self;
        true
    }

    fn name(&self) -> SignalName {
        match self {
            Self::TransactionMetadataWait { .. } => {
                SignalName::Own(culprit_model::message!("view.transaction_metadata.title"))
            }
        }
    }
}

impl Trouble for PostgresDiagnosticSignal {
    fn trigger(&self) -> Trigger {
        Trigger::Own(self.own_trigger())
    }

    fn responsible(&self) -> Responsibility {
        let Self::TransactionMetadataWait { .. } = self;
        crate::who::METADATA
    }

    /// PostgreSQL doesn't measure this wait. So several sessions, or a second poll, have to show that it lasts.
    fn incident_limit(&self) -> Option<IncidentLimit> {
        let Self::TransactionMetadataWait { .. } = self;
        Some(IncidentLimit::Wait(WaitLimit::WAIT))
    }

    /// Everybody who waits for the same kind of metadata waits for the same small part of shared memory.
    fn shared_trouble(&self) -> Option<Cow<'_, str>> {
        let Self::TransactionMetadataWait { mechanism, .. } = self;
        Some(Cow::Borrowed(match mechanism {
            TransactionMetadataWait::Subtransaction => "subtransaction",
            TransactionMetadataWait::MultiXact => "multixact",
        }))
    }

    fn contended(&self) -> Option<Contended> {
        let Self::TransactionMetadataWait { mechanism, .. } = self;
        Some(Contended::Shortage(mechanism.class()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::NativeActivityIdentity;

    #[test]
    fn a_wait_for_transaction_metadata_belongs_to_a_request_that_the_server_named() {
        let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "2020-01-01T05:00:00Z".into() };
        let valid = |session: &str, request: Option<&str>, statement: Option<&str>| {
            PostgresDiagnosticSignal::TransactionMetadataWait {
                key: ActivityKey { session: named(session), request: request.map(named), transaction: None },
                statement_identity: statement.map(NativeIdentity::new),
                mechanism: TransactionMetadataWait::Subtransaction,
            }
            .is_valid()
        };
        assert!(valid("7", Some("statement"), Some("native statement")));
        assert!(valid("7", Some("statement"), None), "the server can name a request without its statement");
        assert!(!valid("", Some("statement"), None), "a session without a name");
        assert!(!valid("7", None, None), "only a request waits for it");
        assert!(!valid("7", Some("statement"), Some("")), "a statement without a name");
    }
}

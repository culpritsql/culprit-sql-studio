//! The transaction metadata mechanism is recorded by the PostgreSQL activity reader.
use crate::transaction_metadata::TransactionMetadataWait;
use culprit_model::{ActivityKey, ActivityScopeBasis, NativeIdentity};
use culprit_protocol::activity::ActivityPoint;
use serde::{Deserialize, Serialize};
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
    pub fn request<S, L>(point: &ActivityPoint<S, L>) -> Option<Self> {
        if !matches!(point.scope, ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::SessionDatabase) {
            return None;
        }
        let mechanism = TransactionMetadataWait::from_class(point.request_wait()?.class?)?;
        Some(Self::TransactionMetadataWait {
            key: point.key.clone(),
            statement_identity: point.statement_identity.clone(),
            mechanism,
        })
    }

    pub fn activity_key(&self) -> &ActivityKey {
        let Self::TransactionMetadataWait { key, .. } = self;
        key
    }

    pub fn is_valid(&self) -> bool {
        let Self::TransactionMetadataWait { key, statement_identity, .. } = self;
        key.is_valid() && key.request.is_some() && statement_identity.as_ref().is_none_or(NativeIdentity::is_valid)
    }
}

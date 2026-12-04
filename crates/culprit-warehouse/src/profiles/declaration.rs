//! Declarative warehouse credential references. These DTOs can move to Auth with the identity configuration.
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CredentialProfile {
    #[cfg(feature = "auth-azure")]
    Azure {
        identity: culprit_auth_azure::IdentityConfig,
    },
    #[cfg(feature = "auth-aws")]
    Aws {
        profile: Option<String>,
    },
    PasswordEnvironment {
        username: String,
        variable: String,
    },
}

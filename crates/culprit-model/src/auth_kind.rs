use std::{
    borrow::{Borrow, Cow},
    fmt,
};

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{Error, ErrorCode, Result};

/// Maximum UTF-8 byte length of an [`AuthKind`] identifier.
pub const MAX_AUTH_KIND_BYTES: usize = 64;

/// Connection option keys owned by built-in authentication kinds.
pub const AWS_REGION_OPTION: &str = "region";
pub const ENTRA_TENANT_OPTION: &str = "entra-tenant";
pub const ENTRA_CLIENT_ID_OPTION: &str = "entra-client-id";
pub const ENTRA_LOGIN_OPTION: &str = "entra-login";
pub const ENTRA_CONNECTION_AUTH_OPTION: &str = "authentication";

/// Parse a connection-string `Authentication=...` selector value strictly into its [`AuthKind`].
/// Empty or unrecognized values return `None` and must be refused rather than defaulting to `PASSWORD`.
pub fn parse_connection_authentication(value: &str) -> Option<AuthKind> {
    match value.trim().to_ascii_lowercase().as_str() {
        "activedirectorydefault"
        | "active directory default"
        | "activedirectoryinteractive"
        | "active directory interactive"
        | "activedirectorymanagedidentity"
        | "active directory managed identity"
        | "activedirectorymsi"
        | "active directory msi"
        | "activedirectoryserviceprincipal"
        | "active directory service principal"
        | "activedirectoryworkloadidentity"
        | "active directory workload identity"
        | "activedirectoryazcli"
        | "active directory azcli"
        | "activedirectorydevicecodeflow"
        | "active directory device code flow"
        | "activedirectoryintegrated"
        | "active directory integrated"
        | "activedirectorypassword"
        | "active directory password"
        | "entra"
        | "entraid"
        | "entra id" => Some(AuthKind::ENTRA),
        "sqlpassword" | "sql password" | "password" => Some(AuthKind::PASSWORD),
        _ => None,
    }
}

/// Open, provider-declared database authentication kind (`[a-z0-9]`, single `-` separators, max 64 bytes).
///
/// Built-in kinds are exposed as associated constants; external authentication providers declare
/// their own validated kind. Because `:` is forbidden, a valid slug also serves as an injective
/// secret-store namespace.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(try_from = "String", into = "String")]
#[ts(type = "string")]
pub struct AuthKind(Cow<'static, str>);

impl AuthKind {
    pub const PASSWORD: Self = Self::from_static("password");
    /// Microsoft Entra ID through the Azure CLI's signed-in account. No secret is stored.
    pub const ENTRA: Self = Self::from_static("entra");
    /// Amazon RDS IAM database authentication: a short-lived token from the AWS CLI's signed-in account. No secret is stored.
    pub const AWS_IAM: Self = Self::from_static("aws-iam");
    pub const NONE: Self = Self::from_static("none");

    pub const fn from_static(value: &'static str) -> Self {
        assert!(valid_auth_kind(value), "invalid auth kind");
        Self(Cow::Borrowed(value))
    }

    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if valid_auth_kind(&value) { Ok(Self(Cow::Owned(value))) } else { Err(crate::invalid_source()) }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_password(&self) -> bool {
        self.as_str() == Self::PASSWORD.as_str()
    }

    pub fn is_none(&self) -> bool {
        self.as_str() == Self::NONE.as_str()
    }

    /// True for any authentication kind resolved through an authentication provider
    /// (every kind other than `password` and `none`). Unregistered kinds fail closed.
    pub fn uses_token_provider(&self) -> bool {
        !self.is_password() && !self.is_none()
    }

    /// Connection option keys read by this authentication kind.
    pub fn declared_options(&self) -> &'static [&'static str] {
        if self.as_str() == Self::AWS_IAM.as_str() {
            &[AWS_REGION_OPTION]
        } else if self.as_str() == Self::ENTRA.as_str() {
            &[ENTRA_TENANT_OPTION, ENTRA_CLIENT_ID_OPTION, ENTRA_LOGIN_OPTION]
        } else {
            &[]
        }
    }

    /// Typed fail-closed refusal when a connector or credential path does not support this kind.
    pub fn unsupported_error(&self) -> Error {
        Error::new(ErrorCode::Unsupported, format!("Unsupported authentication method: {}", self.as_str()))
    }
}

impl Default for AuthKind {
    fn default() -> Self {
        Self::PASSWORD
    }
}

impl TryFrom<String> for AuthKind {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(value)
    }
}

impl From<AuthKind> for String {
    fn from(value: AuthKind) -> Self {
        value.0.into_owned()
    }
}

impl fmt::Display for AuthKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl AsRef<str> for AuthKind {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for AuthKind {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<&str> for AuthKind {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<str> for AuthKind {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

pub(crate) const fn valid_auth_kind(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_AUTH_KIND_BYTES {
        return false;
    }
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    let mut index = 0;
    let mut previous_hyphen = false;
    while index < bytes.len() {
        let byte = bytes[index];
        let allowed = byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
        if !allowed || (byte == b'-' && previous_hyphen) {
            return false;
        }
        previous_hyphen = byte == b'-';
        index += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_builtin_constants_match_wire_spellings() {
        assert_eq!(AuthKind::default(), AuthKind::PASSWORD);
        assert_eq!(AuthKind::PASSWORD.as_str(), "password");
        assert_eq!(AuthKind::ENTRA.as_str(), "entra");
        assert_eq!(AuthKind::AWS_IAM.as_str(), "aws-iam");
        assert_eq!(AuthKind::NONE.as_str(), "none");
        assert!(!AuthKind::PASSWORD.uses_token_provider());
        assert!(!AuthKind::NONE.uses_token_provider());
        assert!(AuthKind::ENTRA.uses_token_provider());
        assert!(AuthKind::AWS_IAM.uses_token_provider());
    }

    #[test]
    fn parse_and_serde_accept_provider_declared_kinds_and_reject_invalid() {
        let custom = AuthKind::parse("custom-oidc-2").unwrap();
        assert_eq!(custom.as_str(), "custom-oidc-2");
        assert!(custom.uses_token_provider());
        let encoded = serde_json::to_string(&custom).unwrap();
        assert_eq!(encoded, r#""custom-oidc-2""#);
        assert_eq!(serde_json::from_str::<AuthKind>(&encoded).unwrap(), custom);

        let max = "a".repeat(MAX_AUTH_KIND_BYTES);
        assert_eq!(AuthKind::parse(max.clone()).unwrap().as_str(), max);
        let too_long = "a".repeat(MAX_AUTH_KIND_BYTES + 1);

        for invalid in [
            "",
            too_long.as_str(),
            "Password",
            "aws_iam",
            "-leading",
            "trailing-",
            "double--hyphen",
            "entra:secret",
            "entra/secret",
            "entra secret",
            "entra\n",
        ] {
            assert!(AuthKind::parse(invalid).is_err(), "accepted invalid auth kind {invalid:?}");
            assert!(
                serde_json::from_value::<AuthKind>(serde_json::json!(invalid)).is_err(),
                "serde accepted invalid auth kind {invalid:?}"
            );
        }
    }

    #[test]
    fn distinct_kinds_never_compare_equal_and_refuse_as_unsupported() {
        let custom_a = AuthKind::parse("provider-a").unwrap();
        let custom_b = AuthKind::parse("provider-b").unwrap();
        assert_ne!(custom_a, custom_b);
        assert_ne!(custom_a, AuthKind::PASSWORD);
        assert_ne!(custom_a, AuthKind::ENTRA);
        assert_ne!(custom_a, AuthKind::AWS_IAM);
        assert_ne!(custom_a, AuthKind::NONE);
        assert_eq!(custom_a.unsupported_error().code, ErrorCode::Unsupported);
    }
}

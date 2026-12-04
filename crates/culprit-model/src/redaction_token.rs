//! The saved operands for a sensitive display value. Authority to compare tokens comes from the caller.

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

const TOKEN_PREFIX: &str = "redacted-";
const SHA256_HEX_LENGTH: usize = 64;

/// A canonical token spelling. Parsing a token establishes its shape only.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(try_from = "String")]
#[ts(type = "string")]
#[engine_owners(api = crate)]
pub struct RedactionToken(String);

impl RedactionToken {
    pub fn parse(value: &str) -> crate::Result<Self> {
        Self::validate(value)?;
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn validate(value: &str) -> crate::Result<()> {
        if value.strip_prefix(TOKEN_PREFIX).is_some_and(|digest| {
            digest.len() == SHA256_HEX_LENGTH
                && digest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }) {
            Ok(())
        } else {
            Err(crate::invalid_source())
        }
    }
}

impl TryFrom<String> for RedactionToken {
    type Error = crate::Error;

    fn try_from(value: String) -> crate::Result<Self> {
        Self::validate(&value)?;
        Ok(Self(value))
    }
}

impl fmt::Display for RedactionToken {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.as_str())
    }
}

/// A private label and its optional equality operand. Plain text alone establishes no matching identity.
#[derive(Clone, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct SensitiveValue {
    pub token: Option<RedactionToken>,
    pub plain: Option<String>,
}

impl SensitiveValue {
    /// Compare only after both values' provenance has been admitted in the same workspace.
    pub fn matches_token_in_same_workspace(&self, other: &Self) -> bool {
        matches!((&self.token, &other.token), (Some(left), Some(right)) if left == right)
    }

    pub fn display_value(&self) -> Option<&str> {
        self.plain.as_deref().or_else(|| self.token.as_ref().map(RedactionToken::as_str))
    }

    pub fn redact_for_share(&mut self) {
        self.plain = None;
    }

    #[must_use]
    pub fn into_shared(mut self) -> Self {
        self.redact_for_share();
        self
    }
}

impl fmt::Display for SensitiveValue {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.display_value().unwrap_or("[redacted]"))
    }
}

impl fmt::Debug for SensitiveValue {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("SensitiveValue")
            .field("token", &self.token)
            .field("has_plain", &self.plain.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EngineId, OwnerVisitor};

    #[test]
    fn token_has_one_wire_spelling_and_makes_no_owner_claim() {
        let wire = format!("redacted-{}", "ae".repeat(32));
        let token = RedactionToken::parse(&wire).unwrap();
        assert_eq!(token.to_string(), wire);
        let encoded = serde_json::to_string(&token).unwrap();
        assert_eq!(encoded, format!("\"{wire}\""));
        assert_eq!(serde_json::from_str::<RedactionToken>(&encoded).unwrap(), token);
        let shared = SensitiveValue { token: Some(token), plain: None };
        OwnerVisitor::<EngineId>::walk(&shared, &mut |_| panic!("a token is not an engine owner")).unwrap();

        for invalid in
            [wire.to_uppercase(), format!("{wire}0"), format!("redacted-{}", "g".repeat(64)), "redacted-".into()]
        {
            assert!(RedactionToken::parse(&invalid).is_err());
            assert!(serde_json::from_value::<RedactionToken>(serde_json::json!(invalid)).is_err());
        }
    }

    #[test]
    fn sharing_drops_plain_and_absence_never_matches_as_identity() {
        let token = RedactionToken::parse(&format!("redacted-{}", "a".repeat(64))).unwrap();
        let private = SensitiveValue { token: Some(token), plain: Some("private label".into()) };
        let shared = private.clone().into_shared();
        assert_eq!(private.display_value(), Some("private label"));
        assert_eq!(shared.display_value(), shared.token.as_ref().map(RedactionToken::as_str));
        assert!(shared.plain.is_none());
        assert!(private.matches_token_in_same_workspace(&shared));
        let raw = SensitiveValue { token: None, plain: Some("private label".into()) };
        let detached = raw.clone().into_shared();
        assert!(!raw.matches_token_in_same_workspace(&raw));
        assert!(!detached.matches_token_in_same_workspace(&detached));
        assert!(!detached.matches_token_in_same_workspace(&shared));
        assert!(!format!("{private:?}").contains("private label"));
    }
}

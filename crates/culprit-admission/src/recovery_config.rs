//! Recovery adapter configuration contains only credential-free options and an independently named credential reference.
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::{collections::BTreeMap, fmt};

const MAX_RECOVERY_OPTIONS: usize = 32;
const MAX_OPTION_KEY_BYTES: usize = 64;
const MAX_OPTION_VALUE_BYTES: usize = 1024;
const MAX_CREDENTIAL_NAME_BYTES: usize = 256;

const FORBIDDEN_OPTION_KEY_SEGMENTS: &[&str] = &[
    "apikey",
    "auth",
    "authorization",
    "bearer",
    "connstr",
    "cookie",
    "credential",
    "credentials",
    "key",
    "keys",
    "passwd",
    "password",
    "private",
    "sas",
    "secret",
    "secrets",
    "sig",
    "signature",
    "token",
    "tokens",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RecoveryOptionValue {
    String(String),
    Bool(bool),
    Integer(i64),
}

impl RecoveryOptionValue {
    fn to_json_value(&self) -> serde_json::Value {
        match self {
            Self::String(value) => serde_json::Value::String(value.clone()),
            Self::Bool(value) => serde_json::Value::Bool(*value),
            Self::Integer(value) => serde_json::Value::Number((*value).into()),
        }
    }
}

impl From<&str> for RecoveryOptionValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<&String> for RecoveryOptionValue {
    fn from(value: &String) -> Self {
        Self::String(value.clone())
    }
}

impl From<String> for RecoveryOptionValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<bool> for RecoveryOptionValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<i64> for RecoveryOptionValue {
    fn from(value: i64) -> Self {
        Self::Integer(value)
    }
}

/// Bounded, flat, credential-free option set for a recovery provider.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct RecoveryOptions(BTreeMap<String, RecoveryOptionValue>);

impl RecoveryOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_entries<K, V>(entries: impl IntoIterator<Item = (K, V)>) -> Result<Self>
    where
        K: Into<String>,
        V: Into<RecoveryOptionValue>,
    {
        let mut options = Self::new();
        for (key, value) in entries {
            options.insert(key, value)?;
        }
        Ok(options)
    }

    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<RecoveryOptionValue>) -> Result<()> {
        let key = key.into();
        let value = value.into();
        validate_option_key(&key)?;
        validate_option_value(&value)?;
        if !self.0.contains_key(&key) && self.0.len() >= MAX_RECOVERY_OPTIONS {
            return Err(locate_error!(invalid()));
        }
        self.0.insert(key, value);
        Ok(())
    }

    pub fn insert_optional(
        &mut self,
        key: impl Into<String>,
        value: Option<impl Into<RecoveryOptionValue>>,
    ) -> Result<()> {
        let key = key.into();
        validate_option_key(&key)?;
        if let Some(value) = value {
            self.insert(key, value)?;
        }
        Ok(())
    }

    pub fn get(&self, key: &str) -> Option<&RecoveryOptionValue> {
        self.0.get(key)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn to_json_value(&self) -> serde_json::Value {
        let map = self.0.iter().map(|(key, value)| (key.clone(), value.to_json_value())).collect();
        serde_json::Value::Object(map)
    }
}

impl<'de> Deserialize<'de> for RecoveryOptions {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = RecoveryOptions;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a flat object of non-secret scalar recovery options")
            }

            fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let mut options = RecoveryOptions::new();
                let mut seen = std::collections::BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom("duplicate recovery option key"));
                    }
                    validate_option_key(&key)
                        .map_err(|_| de::Error::custom("invalid or secret recovery option key"))?;
                    let value: Option<RecoveryOptionValue> = map.next_value()?;
                    if let Some(value) = value {
                        options
                            .insert(key, value)
                            .map_err(|_| de::Error::custom("invalid recovery option value or option count"))?;
                    }
                }
                Ok(options)
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryConfig {
    pub provider: String,
    #[serde(default)]
    pub options: RecoveryOptions,
    pub credential: String,
}

impl RecoveryConfig {
    pub fn validate(&self) -> Result<()> {
        if !valid_provider_name(&self.provider)
            || self.credential.is_empty()
            || self.credential.len() > MAX_CREDENTIAL_NAME_BYTES
            || self.credential.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(locate_error!(invalid()));
        }
        Ok(())
    }
}

pub fn valid_provider_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn validate_option_key(key: &str) -> Result<()> {
    let bytes = key.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_OPTION_KEY_BYTES
        || !bytes[0].is_ascii_lowercase()
        || !bytes.iter().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-'))
    {
        return Err(locate_error!(invalid()));
    }
    if key == "connection_string" || key == "connection-string" {
        return Err(locate_error!(invalid()));
    }
    if key.split(['_', '-']).any(|segment| FORBIDDEN_OPTION_KEY_SEGMENTS.contains(&segment)) {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

fn validate_option_value(value: &RecoveryOptionValue) -> Result<()> {
    let RecoveryOptionValue::String(text) = value else {
        return Ok(());
    };
    if text.len() > MAX_OPTION_VALUE_BYTES || text.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(locate_error!(invalid()));
    }
    if has_embedded_secret(text) {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

fn has_embedded_secret(text: &str) -> bool {
    if let Some((_, rest)) = text.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return true;
        }
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("sharedaccesssignature")
        || lower.contains("accountkey=")
        || lower.contains("?sig=")
        || lower.contains("&sig=")
        || text.contains("-----BEGIN ")
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::InvalidContract.error()
}

#[cfg(test)]
mod tests {
    use super::{MAX_RECOVERY_OPTIONS, RecoveryConfig, RecoveryOptionValue, RecoveryOptions};

    #[test]
    fn accepts_typed_provider_options_and_omits_null_optional_fields() {
        let json = serde_json::json!({
            "provider": "s3",
            "credential": "recovery-profile",
            "options": {
                "bucket": "archive-bucket",
                "region": "us-east-1",
                "prefix": "prod/shard-00",
                "endpoint": "https://s3.example.test",
                "expected_owner": null
            }
        });
        let config: RecoveryConfig = serde_json::from_value(json).unwrap();
        config.validate().unwrap();
        assert_eq!(config.options.len(), 4);
        assert_eq!(config.options.get("bucket"), Some(&RecoveryOptionValue::String("archive-bucket".into())));
        assert_eq!(config.options.get("expected_owner"), None);
        let round_trip: RecoveryConfig = serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();
        assert_eq!(round_trip, config);
    }

    #[test]
    fn refuses_secret_keys_nested_structures_and_embedded_credentials() {
        for bad in [
            r#"{"password":"x"}"#,
            r#"{"sas_token":"sv=2022"}"#,
            r#"{"access_key":"AKIAEXAMPLE"}"#,
            r#"{"client_secret":null}"#,
            r#"{"connection_string":"DefaultEndpointsProtocol=https"}"#,
            r#"{"nested":{"bucket":"a"}}"#,
            r#"{"items":["a"]}"#,
            r#"{"ratio":1.5}"#,
            r#"{"bucket":"a","bucket":"b"}"#,
            r#"{"endpoint":"https://user:pass@storage.example.test"}"#,
            r#"{"endpoint":"https://storage.example.test/container?sv=2022&sig=abc"}"#,
            r#"{"prefix":"SharedAccessSignature=abc"}"#,
        ] {
            assert!(serde_json::from_str::<RecoveryOptions>(bad).is_err(), "expected refusal for {bad}");
        }
    }

    #[test]
    fn enforces_option_count_cap() {
        let mut options = RecoveryOptions::new();
        for index in 0..MAX_RECOVERY_OPTIONS {
            options.insert(format!("opt_{index}"), index as i64).unwrap();
        }
        assert!(options.insert("opt_overflow", true).is_err());
    }

    #[test]
    fn null_option_keys_count_toward_option_cap() {
        let mut at_limit = serde_json::Map::new();
        for index in 0..MAX_RECOVERY_OPTIONS {
            at_limit.insert(format!("opt_{index}"), serde_json::Value::Null);
        }
        let parsed: RecoveryOptions = serde_json::from_value(serde_json::Value::Object(at_limit.clone())).unwrap();
        assert!(parsed.is_empty());

        at_limit.insert("opt_overflow".into(), serde_json::Value::Null);
        assert!(
            serde_json::from_value::<RecoveryOptions>(serde_json::Value::Object(at_limit)).is_err(),
            "null-valued keys must count against MAX_RECOVERY_OPTIONS"
        );
    }

    #[test]
    fn refuses_separatorless_secret_keys_secret_values_lowercase_pem_and_unknown_builtin_keys() {
        for bad in [
            r#"{"clientsecret":"x"}"#,
            r#"{"accesskey":"AKIAEXAMPLE"}"#,
            r#"{"dbpassword":"x"}"#,
            r#"{"sastoken":"sv=2022"}"#,
            r#"{"privatekey":"x"}"#,
            r#"{"connectionstring":"DefaultEndpointsProtocol=https"}"#,
            r#"{"prefix":"-----begin private key-----"}"#,
            r#"{"prefix":"-----BeGiN RSA PRIVATE KEY-----"}"#,
            r#"{"prefix":"Bearer canary-bearer-value"}"#,
            r#"{"prefix":"password=canary-pass"}"#,
            r#"{"prefix":"clientsecret=canary-secret"}"#,
        ] {
            assert!(serde_json::from_str::<RecoveryOptions>(bad).is_err(), "expected refusal for {bad}");
        }

        let bad_s3: RecoveryConfig = serde_json::from_value(serde_json::json!({
            "provider": "s3",
            "credential": "recovery-profile",
            "options": { "bucket": "archive-bucket", "unexpected_option": "value" }
        }))
        .unwrap();
        assert!(bad_s3.validate().is_err(), "s3 must enforce closed option allow-list");

        let bad_azure: RecoveryConfig = serde_json::from_value(serde_json::json!({
            "provider": "azure-blob",
            "credential": "recovery-profile",
            "options": { "account": "culprittest", "bucket": "wrong-kind" }
        }))
        .unwrap();
        assert!(bad_azure.validate().is_err(), "azure-blob must enforce closed option allow-list");
    }
}

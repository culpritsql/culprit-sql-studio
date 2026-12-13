//! Carry only TLS settings declared by the engine's connection descriptor.
use std::{collections::BTreeMap, path::Path};

use culprit_model::connection_security::ConnectionSecuritySpec;
use culprit_protocol::connection::ConnectionSpec;
use serde_json::Value;

use crate::connstr;
use crate::json::Json;

#[derive(Default)]
pub(super) struct SourceTls {
    entries: Vec<(String, Option<String>)>,
    parse_failed: bool,
}

#[derive(Default)]
pub(super) struct ImportTls {
    pub(super) imported_mode: bool,
    pub(super) omitted: bool,
}

impl SourceTls {
    pub(super) fn from_url(input: Option<&str>) -> Self {
        match input {
            None => Self::default(),
            Some(url) => match connstr::source_properties(url) {
                Ok(props) => Self {
                    entries: props.into_iter().map(|(key, value)| (key, Some(value))).collect(),
                    parse_failed: false,
                },
                Err(_) => Self { entries: Vec::new(), parse_failed: true },
            },
        }
    }

    pub(super) fn json(&mut self, values: &Json) {
        for (key, value) in values.fields() {
            let value = match value.scalar() {
                Some(Value::Bool(value)) => Some(value.to_string()),
                Some(Value::String(value)) => Some(value.clone()),
                _ => None,
            };
            self.entries.push((key.clone(), value));
        }
    }

    pub(super) fn record(&mut self, key: &str, value: Option<&str>) {
        self.entries.push((key.into(), value.map(str::to_owned)));
    }

    pub(super) fn combine(&mut self, other: Self) {
        self.entries.extend(other.entries);
        self.parse_failed |= other.parse_failed;
    }

    /// The parser's options map is lossy. Use the original property pairs to detect disagreement.
    pub(super) fn apply_for_profile(&self, spec: &mut ConnectionSpec, profile: &culprit_model::Profile) -> ImportTls {
        let kept = honoured_options(profile, &spec.options);
        let security = profile.connection_security();
        let result = self.apply_in(spec, security.as_ref());
        for (key, value) in kept {
            spec.options.entry(key).or_insert(value);
        }
        result
    }

    /// The parser's options map is lossy. Use the original property pairs to detect disagreement.
    pub(super) fn apply_in(&self, spec: &mut ConnectionSpec, security: Option<&ConnectionSecuritySpec>) -> ImportTls {
        spec.options.clear();
        let Some(security) = security else {
            return ImportTls { imported_mode: false, omitted: self.parse_failed };
        };
        let mode =
            self.agreed(keys(&security.mode_option, &security.mode_aliases), |value| security.import_mode(value));
        let ca = self.agreed(keys(&security.ca_option, &security.ca_aliases), ca_path);
        let hostname = self.agreed(security.hostname_option.iter().map(String::as_str), single_line);
        let trust = self.agreed(
            security.trust_certificate_option.iter().map(String::as_str),
            culprit_protocol::connection::parse_bool_flag,
        );
        let token = spec.auth.uses_token_provider();
        let mode_was_stated = !matches!(mode, Ok(None));
        let ca_declared = !matches!(ca, Ok(None));
        let mode = mode
            .ok()
            .flatten()
            .map(|mode| security.mode_with_imported_ca(mode, ca_declared))
            .filter(|mode| !token || mode.verifies_identity);
        let mut result = ImportTls {
            imported_mode: mode.is_some(),
            omitted: self.parse_failed || (mode_was_stated && mode.is_none()),
        };

        let Some(mode) = mode else {
            result.omitted |= !matches!((ca, hostname, trust), (Ok(None), Ok(None), Ok(None | Some(false))));
            if token {
                store_verified_default(spec, security);
            }
            return result;
        };

        spec.options.insert(security.mode_option.clone(), mode.value.clone());
        result.omitted |= save_option(spec, Some(&security.ca_option), ca, mode.uses_ca && security.ca_is_exclusive);
        result.omitted |= save_option(spec, security.hostname_option.as_ref(), hostname, mode.certificate_options);
        // A declared CA requests validation. Do not retain a bypass alongside it, even
        // when the CA itself must be omitted.
        result.omitted |= match trust {
            Ok(Some(true)) if mode.certificate_options && mode.allows_trust_certificate && !token && !ca_declared => {
                let key = security.trust_certificate_option.as_ref().expect("a carried override has a declared key");
                spec.options.insert(key.clone(), "true".into());
                false
            }
            Ok(None | Some(false)) => false,
            _ => true,
        };
        result
    }

    fn agreed<'a, T: PartialEq>(
        &'a self,
        names: impl Iterator<Item = &'a str>,
        parse: impl Fn(&'a str) -> Option<T>,
    ) -> Result<Option<T>, ()> {
        let names = names.collect::<Vec<_>>();
        let mut agreed = None;
        for (key, value) in &self.entries {
            if names.iter().any(|name| name.eq_ignore_ascii_case(key)) {
                let value = value.as_deref().and_then(&parse).ok_or(())?;
                if agreed.as_ref().is_some_and(|earlier| earlier != &value) {
                    return Err(());
                }
                agreed = Some(value);
            }
        }
        Ok(agreed)
    }
}

impl From<&BTreeMap<String, String>> for SourceTls {
    fn from(options: &BTreeMap<String, String>) -> Self {
        Self {
            entries: options.iter().map(|(key, value)| (key.clone(), Some(value.clone()))).collect(),
            parse_failed: false,
        }
    }
}

/// Keep only non-TLS options declared by `profile` (`connection_option` or `auth_option`), stored under
/// their canonical key with trimmed non-empty values.
pub(super) fn honoured_options(
    profile: &culprit_model::Profile,
    options: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut kept = BTreeMap::new();
    for (key, value) in options {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(canonical) = profile.connection_option(key).or_else(|| profile.auth_option(key)) {
            kept.entry(canonical.to_owned()).or_insert_with(|| trimmed.to_owned());
        }
    }
    kept
}

fn keys<'a>(name: &'a str, aliases: &'a [String]) -> impl Iterator<Item = &'a str> {
    std::iter::once(name).chain(aliases.iter().map(String::as_str))
}

fn single_line(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    (!trimmed.is_empty() && !value.chars().any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}')))
        .then_some(trimmed)
}

fn ca_path(value: &str) -> Option<&str> {
    // A source-relative path or a bare selector such as system or rds cannot name an imported file.
    single_line(value).filter(|path| Path::new(path).is_absolute() && !path.contains("-----BEGIN "))
}

fn save_option(
    spec: &mut ConnectionSpec,
    key: Option<&String>,
    supplied: Result<Option<&str>, ()>,
    allowed: bool,
) -> bool {
    match (supplied, allowed, key) {
        (Ok(None), ..) => false,
        (Ok(Some(value)), true, Some(key)) => {
            spec.options.insert(key.clone(), value.into());
            false
        }
        _ => true,
    }
}

pub(crate) fn store_verified_default(spec: &mut ConnectionSpec, security: &ConnectionSecuritySpec) {
    spec.options.insert(security.mode_option.clone(), security.default_mode.clone());
}

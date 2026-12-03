//! Carry only TLS settings declared by the engine's connection descriptor.
use std::collections::BTreeMap;

use culprit_core::{AuthKind, ConnectionSpec, cloud::aws::RDS_CA, connection_security::ConnectionSecuritySpec};
use serde_json::Value;

use super::json::Json;
use crate::connstr;

#[derive(Default)]
pub(super) struct SourceTls(Vec<(String, Option<String>)>);

#[derive(Default)]
pub(super) struct ImportTls {
    pub(super) imported_mode: bool,
    pub(super) omitted: bool,
}

impl SourceTls {
    pub(super) fn from_url(input: Option<&str>) -> Self {
        Self(
            input
                .and_then(|url| connstr::source_properties(url).ok())
                .into_iter()
                .flatten()
                .map(|(key, value)| (key, Some(value)))
                .collect(),
        )
    }

    pub(super) fn json(&mut self, values: &Json) {
        for (key, value) in values.fields() {
            let value = match value.scalar() {
                Some(Value::Bool(value)) => Some(value.to_string()),
                Some(Value::String(value)) => Some(value.clone()),
                _ => None,
            };
            self.0.push((key.clone(), value));
        }
    }

    pub(super) fn record(&mut self, key: &str, value: Option<&str>) {
        self.0.push((key.into(), value.map(str::to_owned)));
    }

    pub(super) fn combine(&mut self, other: Self) {
        self.0.extend(other.0);
    }

    /// The parser's options map is lossy. Use the original property pairs to detect disagreement.
    pub(super) fn apply(&self, spec: &mut ConnectionSpec) -> ImportTls {
        spec.options = application_intent(&spec.options);
        let Some(security) = spec.engine.and_then(|engine| engine.spec().connection_security()) else {
            return ImportTls::default();
        };
        let mode =
            self.agreed(keys(&security.mode_option, &security.mode_aliases), |value| security.import_mode(value));
        let ca = self.agreed(keys(&security.ca_option, &security.ca_aliases), |value| {
            ca_path(value).filter(|path| !(*path == "system" && security.has_system_ca_selector()))
        });
        let hostname = self.agreed(security.hostname_option.iter().map(String::as_str), single_line);
        let trust = self.agreed(security.trust_certificate_option.iter().map(String::as_str), |value| {
            match value.trim().to_ascii_lowercase().as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            }
        });
        let token = matches!(spec.auth, AuthKind::Entra | AuthKind::AwsIam);
        let mode_was_stated = !matches!(mode, Ok(None));
        let ca_declared = !matches!(ca, Ok(None));
        let mode = mode
            .ok()
            .flatten()
            .map(|mode| security.mode_with_imported_ca(mode, ca_declared))
            .filter(|mode| !token || mode.verifies_identity);
        let mut result = ImportTls { imported_mode: mode.is_some(), omitted: mode_was_stated && mode.is_none() };

        let Some(mode) = mode else {
            result.omitted |= !matches!((ca, hostname, trust), (Ok(None), Ok(None), Ok(None | Some(false))));
            if token {
                store_verified_default(spec, &security);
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
                let key = security.trust_certificate_option.expect("a carried override has a declared key");
                spec.options.insert(key, "true".into());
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
        for (key, value) in &self.0 {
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
        Self(options.iter().map(|(key, value)| (key.clone(), Some(value.clone()))).collect())
    }
}

pub(super) fn application_intent(options: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    options
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("applicationIntent"))
        .map(|(_, value)| BTreeMap::from([("applicationIntent".to_owned(), value.clone())]))
        .unwrap_or_default()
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
    single_line(value).filter(|path| !path.eq_ignore_ascii_case(RDS_CA) && !path.contains("-----BEGIN "))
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

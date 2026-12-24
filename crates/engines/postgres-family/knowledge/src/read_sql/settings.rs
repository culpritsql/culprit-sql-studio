//! Settings interpreted from the original session and server scope.

use culprit_model::{MeasurementScope, Result, catalog::Setting, ids::valid_evidence_key};
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};
use culprit_protocol::{CollectionStop, NativeRow};

pub const SOURCE: &str = "pg_settings";
pub const NAMESPACE: &str = "pg_catalog.pg_settings";
use culprit_model::catalog::MAX_NATIVE_SETTING_VALUE_BYTES;

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct SettingRow {
    pub name: String,
    pub setting: Option<String>,
    pub unit: Option<String>,
    pub boot_value: Option<String>,
    pub source: String,
    pub context: String,
    pub pending_restart: bool,
}

impl SettingRow {
    /// Bind an owner-decoded row to the shared settings observation envelope.
    pub fn into_observation(self, node: Option<&str>) -> Result<SettingObservation> {
        let scope = self.scope(if node.is_some() { MeasurementScope::Node } else { MeasurementScope::Server });
        let observation = SettingObservation {
            source: SOURCE.into(),
            namespace: namespace(node),
            name: self.name,
            scope,
            nature: SettingNature::Configuration,
            value: None,
            value_in_use: self.setting,
            value_for_secondary: None,
            unit: self.unit,
            native_context: Some(self.context),
            pending_restart: Some(self.pending_restart),
            native_is_default: Some(self.source == "default"),
            native_source: Some(self.source),
            default_source: if self.boot_value.is_some() {
                SettingDefaultSource::NativeValue
            } else {
                SettingDefaultSource::Unknown
            },
            default_value: self.boot_value,
        };
        observation.is_valid().then_some(observation).ok_or_else(|| CollectionStop::InvalidPage.error())
    }

    pub fn scope(&self, server_scope: MeasurementScope) -> MeasurementScope {
        scope(&self.source, &self.context, server_scope)
    }
}

/// A fixed catalog projection with separately bound native setting names.
#[derive(Clone, Copy)]
pub struct SettingsRead(&'static [&'static [&'static str]]);

impl SettingsRead {
    pub const fn new(groups: &'static [&'static [&'static str]]) -> Self {
        Self(groups)
    }

    pub fn names(self) -> impl Iterator<Item = &'static str> {
        self.0.iter().flat_map(|group| group.iter().copied())
    }

    pub const fn rows(self) -> usize {
        let (mut rows, mut group) = (0, 0);
        while group < self.0.len() {
            rows += self.0[group].len();
            group += 1;
        }
        rows
    }

    pub fn sql(self, limit: usize) -> String {
        query(self.rows(), limit)
    }

    pub fn decode(self, row: &impl NativeRow) -> Result<SettingRow> {
        let invalid = || CollectionStop::InvalidPage.error();
        let optional = |alias| {
            let value = row.value(alias).ok_or_else(invalid)?;
            if value.is_some_and(|text| text.len() > MAX_NATIVE_SETTING_VALUE_BYTES) {
                return Err(invalid());
            }
            Ok(value.map(str::to_owned))
        };
        let required = |alias| optional(alias)?.filter(|value| !value.is_empty()).ok_or_else(invalid);
        let name = required("name")?;
        if !self.names().any(|allowed| allowed == name) || !valid_evidence_key(&name) {
            return Err(invalid());
        }
        let pending_restart = match row.value("pending_restart").flatten() {
            Some("t" | "true" | "on" | "1") => true,
            Some("f" | "false" | "off" | "0") => false,
            _ => return Err(invalid()),
        };
        Ok(SettingRow {
            name,
            setting: optional("setting")?,
            unit: optional("unit")?,
            boot_value: optional("boot_value")?,
            source: required("source")?,
            context: required("context")?,
            pending_restart,
        })
    }

    /// The caller holds the session and resolves shutdown. A failed read yields no observations.
    pub async fn acquire<R, F>(
        self,
        limit: usize,
        query: impl FnOnce(String, Vec<&'static str>, usize) -> F,
    ) -> Result<Vec<SettingRow>>
    where
        R: NativeRow,
        F: std::future::Future<Output = Result<Vec<R>>>,
    {
        let rows = query(self.sql(limit), self.names().collect(), limit).await?;
        if rows.len() > limit {
            return Err(CollectionStop::RowLimit.error());
        }
        rows.iter().map(|row| self.decode(row)).collect()
    }
}

pub fn namespace(node: Option<&str>) -> String {
    match node {
        Some(node) => format!("{NAMESPACE}@{node}"),
        None => NAMESPACE.into(),
    }
}

/// Scope and units in a recorded setting carry meaning independently of driver or access path.
pub fn project(
    namespace: &str,
    scope: MeasurementScope,
    name: &str,
    observed: Option<&str>,
    unit: Option<&str>,
    default: Option<&str>,
) -> Option<Setting> {
    let scope = match scope {
        MeasurementScope::Server if namespace == NAMESPACE => "server",
        MeasurementScope::Session if namespace == NAMESPACE => "session",
        MeasurementScope::Node
            if namespace.strip_prefix(NAMESPACE)?.strip_prefix('@').is_some_and(|id| !id.is_empty()) =>
        {
            "node"
        }
        _ => return None,
    };
    Some(Setting {
        name: name.into(),
        value: pretty_value(observed?, unit)?,
        default_value: default.and_then(|value| pretty_value(value, unit)),
        scope: scope.into(),
    })
}

pub fn scope(source: &str, context: &str, server_scope: MeasurementScope) -> MeasurementScope {
    if source == "session" || matches!(context, "user" | "superuser" | "backend" | "superuser-backend") {
        MeasurementScope::Session
    } else {
        server_scope
    }
}

fn query(names: usize, limit: usize) -> String {
    // Bind the allowlist as text[] in the provider. No names become SQL text.
    let limit =
        super::bounded_rows(u32::try_from(limit).unwrap_or(u32::MAX)).min(u32::try_from(names).unwrap_or(u32::MAX));
    format!(
        "SELECT name,setting,unit,boot_val AS boot_value,source,context,pending_restart
        FROM pg_catalog.pg_settings WHERE name=ANY($1::text[]) ORDER BY name LIMIT {limit}"
    )
}

fn pretty_value(value: &str, unit: Option<&str>) -> Option<String> {
    let Some(unit) = unit else { return Some(value.into()) };
    let number = match value.trim().parse::<i64>() {
        Ok(number) => number,
        Err(_) if matches!(unit, "B" | "kB" | "8kB" | "16kB" | "32kB" | "MB" | "ms" | "s" | "min") => return None,
        Err(_) => return Some(value.into()),
    };
    if number < 0 {
        return Some(number.to_string());
    }
    const MEMORY: &[(&str, i64)] = &[("TB", 1 << 40), ("GB", 1 << 30), ("MB", 1 << 20), ("kB", 1 << 10), ("B", 1)];
    const TIME: &[(&str, i64)] = &[("d", 86_400_000), ("h", 3_600_000), ("min", 60_000), ("s", 1_000), ("ms", 1)];
    let (base, scale) = match unit {
        "B" => (MEMORY, 1),
        "kB" => (MEMORY, 1 << 10),
        "8kB" => (MEMORY, 8 << 10),
        "16kB" => (MEMORY, 16 << 10),
        "32kB" => (MEMORY, 32 << 10),
        "MB" => (MEMORY, 1 << 20),
        "ms" => (TIME, 1),
        "s" => (TIME, 1_000),
        "min" => (TIME, 60_000),
        _ => return Some(format!("{value} {unit}")),
    };
    let amount = number.checked_mul(scale)?;
    if amount == 0 {
        return Some(format!("0{}", base.last().map(|(unit, _)| *unit).unwrap_or("")));
    }
    for (label, size) in base {
        if amount % size == 0 {
            return Some(format!("{}{label}", amount / size));
        }
    }
    Some(amount.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        pin::pin,
        task::{Context, Poll, Waker},
    };

    const READ: SettingsRead = SettingsRead::new(&[&["work_mem"]]);

    struct Row(Option<&'static str>);

    impl NativeRow for Row {
        fn value(&self, alias: &str) -> Option<Option<&str>> {
            match alias {
                "name" => Some(Some("work_mem")),
                "setting" => Some(self.0),
                "unit" => Some(Some("kB")),
                "boot_value" => Some(None),
                "context" => Some(Some("sighup")),
                "source" => Some(Some("configuration file")),
                "pending_restart" => Some(Some("f")),
                _ => None,
            }
        }
    }

    fn acquire(rows: Result<Vec<Row>>) -> Result<Vec<SettingRow>> {
        let read = READ.acquire(2, |sql, names, limit| {
            assert!(sql.contains("name=ANY($1::text[]) ORDER BY name LIMIT 1"));
            assert_eq!(names, ["work_mem"]);
            assert_eq!(limit, 2);
            std::future::ready(rows)
        });
        match pin!(read).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(result) => result,
            Poll::Pending => panic!("the scripted query completes immediately"),
        }
    }

    #[test]
    fn live_and_selected_settings_share_the_decoder_and_preserve_missing_values() {
        for (setting, expected) in [(Some("4096"), Some("4MB")), (None, None)] {
            let live = acquire(Ok(vec![Row(setting)])).unwrap().remove(0);
            assert_eq!(READ.decode(&Row(setting)).unwrap(), live);
            for (node, installed_scope) in [(None, MeasurementScope::Server), (Some("node"), MeasurementScope::Node)] {
                let projected = project(
                    &namespace(node),
                    live.scope(installed_scope),
                    &live.name,
                    live.setting.as_deref(),
                    live.unit.as_deref(),
                    live.boot_value.as_deref(),
                );
                assert_eq!(projected.as_ref().map(|value| value.value.as_str()), expected);
                assert!(projected.is_none_or(|value| value.default_value.is_none()));
            }
        }
        assert_eq!(
            CollectionStop::from_error(&acquire(Ok(vec![Row(None), Row(None), Row(None)])).unwrap_err()),
            CollectionStop::RowLimit
        );
        for reason in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
            assert_eq!(CollectionStop::from_error(&acquire(Err(reason.error())).unwrap_err()), reason);
        }
    }
}

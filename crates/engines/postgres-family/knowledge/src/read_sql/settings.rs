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
    /// Where the value comes from, in the server's own words. Unknown where the server names only a session of ours.
    pub source: Option<String>,
    pub context: String,
    pub pending_restart: bool,
}

impl SettingRow {
    /// Bind an owner-decoded row to the shared settings observation envelope.
    pub fn into_observation(self, node: Option<&str>) -> Result<SettingObservation> {
        let scope = self.scope(if node.is_some() { MeasurementScope::Node } else { MeasurementScope::Server });
        let native_is_default = self.is_default();
        let is_own_choice = scope == MeasurementScope::Session && !self.is_configured();
        let observation = SettingObservation {
            source: SOURCE.into(),
            namespace: namespace(node),
            name: self.name,
            scope,
            nature: if is_own_choice { SettingNature::State } else { SettingNature::Configuration },
            value: None,
            value_in_use: self.setting,
            value_for_secondary: None,
            unit: self.unit,
            native_context: Some(self.context),
            pending_restart: Some(self.pending_restart),
            native_is_default,
            native_source: self.source,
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
        // A session may have a value of its own for these, so one that we read is no statement about all of them.
        match self.context.as_str() {
            "user" | "superuser" | "backend" | "superuser-backend" => MeasurementScope::Session,
            _ => server_scope,
        }
    }

    /// Whether the server took the value from its own configuration or from that of the database, by its own words. Each
    /// session that chooses nothing gets the same one. `user` and `database user` are only about the login that asked.
    fn is_configured(&self) -> bool {
        matches!(
            self.source.as_deref(),
            Some("default" | "configuration file" | "command line" | "environment variable" | "global" | "database")
        )
    }

    /// Another value than the built-in one is never the default. The same one can still stand in a file.
    fn is_default(&self) -> Option<bool> {
        match self.source.as_deref() {
            Some(source) => Some(source == "default"),
            None => (self.setting != self.boot_value).then_some(false),
        }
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
        // The server answers for the session that asks. What that session set itself says nothing about the server.
        let source = required("source")?;
        let (setting, source) = match source.as_str() {
            "session" => (optional("reset_value")?, optional("reset_source")?),
            // Sent at the login, so no other value of it can be asked for.
            "client" => (None, Some(source)),
            _ => (optional("setting")?, Some(source)),
        };
        Ok(SettingRow {
            name,
            setting,
            unit: optional("unit")?,
            boot_value: optional("boot_value")?,
            source,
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

fn names_a_node(namespace: &str) -> bool {
    namespace.strip_prefix(NAMESPACE).and_then(|rest| rest.strip_prefix('@')).is_some_and(|node| !node.is_empty())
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
        MeasurementScope::Session if namespace == NAMESPACE || names_a_node(namespace) => "session",
        MeasurementScope::Node if names_a_node(namespace) => "node",
        _ => return None,
    };
    Some(Setting {
        name: name.into(),
        value: pretty_value(observed?, unit)?,
        default_value: default.and_then(|value| pretty_value(value, unit)),
        scope: scope.into(),
    })
}

fn query(names: usize, limit: usize) -> String {
    // Bind the allowlist as text[] in the provider. No names become SQL text.
    let limit =
        super::bounded_rows(u32::try_from(limit).unwrap_or(u32::MAX)).min(u32::try_from(names).unwrap_or(u32::MAX));
    // For a value that our own session set, reset_val is the one it had at the login. The view doesn't say where that
    // came from. What ALTER ROLE and ALTER DATABASE set for a login is in pg_db_role_setting, the strongest first.
    format!(
        "SELECT name,setting,unit,boot_val AS boot_value,reset_val AS reset_value,source,
        CASE WHEN source='session' THEN (SELECT CASE WHEN s.setrole=0 AND s.setdatabase=0 THEN 'global'
            WHEN s.setrole=0 THEN 'database' WHEN s.setdatabase=0 THEN 'user' ELSE 'database user' END
            FROM pg_catalog.pg_db_role_setting s
            WHERE s.setdatabase IN (0,(SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()))
            AND s.setrole IN (0,(SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname=SESSION_USER))
            AND EXISTS (SELECT 1 FROM pg_catalog.unnest(s.setconfig) AS c(entry)
                WHERE pg_catalog.split_part(c.entry,'=',1)=pg_settings.name)
            ORDER BY s.setrole=0,s.setdatabase=0 LIMIT 1) END AS reset_source,
        context,pending_restart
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

    struct Answer([(&'static str, Option<&'static str>); 9]);

    impl NativeRow for Answer {
        fn value(&self, alias: &str) -> Option<Option<&str>> {
            self.0.iter().find(|(name, _)| *name == alias).map(|(_, value)| *value)
        }
    }

    fn answer(
        source: &'static str,
        reset_source: Option<&'static str>,
        reset: &'static str,
        context: &'static str,
    ) -> SettingObservation {
        let row = Answer([
            ("name", Some("work_mem")),
            ("setting", Some("64")),
            ("unit", Some("kB")),
            ("boot_value", Some("4096")),
            ("reset_value", Some(reset)),
            ("source", Some(source)),
            ("reset_source", reset_source),
            ("context", Some(context)),
            ("pending_restart", Some("f")),
        ]);
        READ.decode(&row).unwrap().into_observation(None).unwrap()
    }

    #[test]
    fn a_value_of_our_own_session_is_never_the_servers() {
        // The value from before our own SET, and where that came from if the server says so.
        for (reset_source, reset, native_is_default) in [
            (None, "8192", Some(false)),
            // The built-in value can still stand in a file.
            (None, "4096", None),
            (Some("user"), "4096", Some(false)),
            (Some("database"), "8192", Some(false)),
        ] {
            let ours = answer("session", reset_source, reset, "user");
            assert_eq!(ours.value_in_use.as_deref(), Some(reset));
            assert_eq!(ours.native_source.as_deref(), reset_source);
            assert_eq!(ours.native_is_default, native_is_default);
            assert_eq!(ours.scope, MeasurementScope::Session, "each session can have a value of its own");
        }
        // Our login sent this one, and nothing says what an application would have.
        let sent = answer("client", None, "64", "user");
        assert_eq!((sent.value_in_use, sent.native_source.as_deref()), (None, Some("client")));
        for (source, is_default) in [("default", true), ("configuration file", false), ("user", false)] {
            let other = answer(source, None, "4096", "sighup");
            assert_eq!(other.value_in_use.as_deref(), Some("64"));
            assert_eq!((other.native_source.as_deref(), other.native_is_default), (Some(source), Some(is_default)));
            assert_eq!(other.scope, MeasurementScope::Server);
        }
    }

    /// Only the server's own words count. `reset_val` of a value that our session set has none of them if nobody chose it for
    /// the login, and then it can also come from the client.
    #[test]
    fn a_value_is_configured_if_every_session_gets_it_that_chooses_none() {
        for (source, reset_source, expected) in [
            ("default", None, true),
            ("configuration file", None, true),
            ("command line", None, true),
            ("environment variable", None, true),
            ("global", None, true),
            ("database", None, true),
            ("user", None, false),
            ("database user", None, false),
            ("client", None, false),
            ("session", None, false),
            ("session", Some("database"), true),
            ("session", Some("user"), false),
        ] {
            let row = answer(source, reset_source, "4096", "user");
            assert_eq!(row.scope, MeasurementScope::Session);
            let is_configured = row.nature == SettingNature::Configuration;
            assert_eq!(is_configured, expected, "{source}, {reset_source:?}");
        }
        // No session can change this one, so the value is the server's wherever it came from.
        assert_eq!(answer("session", None, "4096", "sighup").nature, SettingNature::Configuration);
    }

    #[test]
    fn a_session_setting_keeps_its_scope_with_or_without_a_node() {
        let session =
            |source: &str| project(source, MeasurementScope::Session, "work_mem", Some("4096"), Some("kB"), None);
        for source in [namespace(None), namespace(Some("tserver-1"))] {
            let setting = session(&source).unwrap();
            assert_eq!(setting.scope, "session");
            assert_eq!(setting.value, "4MB");
        }
        assert!(session(&namespace(Some(""))).is_none());
        assert!(session("other.settings").is_none());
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

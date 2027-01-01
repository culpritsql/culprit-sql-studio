//! Native SHOW GLOBAL VARIABLES metadata and projection for live and retained reads.

use culprit_check_kit::own_settings::OwnSettings;
use culprit_protocol::{
    NativeReadContext, SourcePartition,
    settings::{SettingDefaultSource, SettingNature, SettingObservation},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use ts_rs::TS;

use culprit_model::{
    EngineOwners, MeasurementScope, Platform, ProductDescriptor, Result,
    catalog::{MAX_NATIVE_SETTING_VALUE_BYTES, Setting},
    i18n::CatalogKey,
};

use crate::{
    galera::MARIADB_GALERA_FIELDS,
    invalid,
    operations::{GlobalVariable, STATUS, all_setting_names, global_variables},
    reads::{Flavor, NativeEvidenceRow, ScanRow},
};

const EXTRA_CONFIGURATION_NAMES: &[&str] = &["read_only", "thread_cache_size", "wsrep_on"];
const EXTRA_STATUS_NAMES: &[&str] = &["Innodb_row_lock_time_avg", "Performance_schema_digest_lost"];
pub const DIGEST_LOST: &str = "performance_schema_digest_lost";
pub const UNTRACKED_MS: &str = "performance_schema.untracked_ms";
pub const UNTRACKED_STATEMENTS: &str = "performance_schema.untracked_statements";
pub const NON_CONFIG_SETTINGS: &[&str] = &[DIGEST_LOST, UNTRACKED_STATEMENTS, UNTRACKED_MS];

pub const SOURCE: &str = "global-variables";
pub const NAMESPACE: &str = "global";
pub const MAX_ROWS: u32 = 24;

pub(crate) const PAGE_CHECKSUMS: &str = "innodb_checksum_algorithm";
pub const TURN_ON_CHECKSUMS: CatalogKey<'static> = culprit_model::catalog_key!("provider.mysql.page_checksums.turn_on");

/// Whether the server compares each page that it reads with its checksum. With `none` it writes a fixed number instead.
pub fn page_checksums(settings: &[Setting]) -> Option<bool> {
    let algorithm = Setting::unique_server(settings, PAGE_CHECKSUMS)?.value.to_ascii_lowercase();
    (!algorithm.is_empty()).then_some(!matches!(algorithm.as_str(), "none" | "strict_none"))
}

/// Global long_query_time is measured in seconds. A session override or another recorded
/// value with the same name cannot establish the server's logging threshold.
pub(crate) fn slow_log_threshold_ms(settings: &[Setting]) -> Option<f64> {
    let threshold = Setting::unique_server(settings, "long_query_time")?;
    let seconds = threshold.value.trim().parse::<f64>().ok()?;
    let milliseconds = seconds * 1_000.0;
    (seconds >= 0.0 && milliseconds.is_finite()).then_some(milliseconds)
}

#[derive(Clone, Copy)]
pub enum VariableSet {
    Configuration,
    Status,
}

impl VariableSet {
    pub const fn source(self) -> &'static str {
        match self {
            Self::Configuration => "global-variables",
            Self::Status => "global-status",
        }
    }

    fn allowed_name(self, requested: &str) -> Result<&'static str> {
        match self {
            Self::Configuration => all_setting_names()
                .chain(EXTRA_CONFIGURATION_NAMES.iter().copied())
                .chain(crate::audit_trail::VARIABLES)
                .find(|candidate| candidate.eq_ignore_ascii_case(requested))
                .ok_or_else(invalid),
            Self::Status => STATUS
                .iter()
                .map(|spec| spec.name)
                .chain(MARIADB_GALERA_FIELDS.iter().copied())
                .chain(EXTRA_STATUS_NAMES.iter().copied())
                .find(|candidate| candidate.eq_ignore_ascii_case(requested))
                .ok_or_else(invalid),
        }
    }

    /// Build a `SHOW GLOBAL VARIABLES/STATUS WHERE Variable_name IN (...)` statement after checking every requested
    /// name at runtime against the closed static allowlist for this variable set.
    pub fn query(self, names: &[&str]) -> Result<String> {
        if names.is_empty() {
            return Err(invalid());
        }
        let kind = match self {
            Self::Configuration => "VARIABLES",
            Self::Status => "STATUS",
        };
        let list = names
            .iter()
            .map(|name| self.allowed_name(name).and_then(culprit_mysql_portable::quote_string_literal))
            .collect::<Result<Vec<_>>>()?
            .join(", ");
        Ok(format!("SHOW GLOBAL {kind} WHERE Variable_name IN ({list})"))
    }
}

pub fn decode_variables(rows: &[impl NativeEvidenceRow]) -> Result<Vec<(String, String)>> {
    let mut values = Vec::new();
    for row in rows {
        if let (Some(name), Some(value)) = (row.native_text("variable_name")?, row.native_text("value")?) {
            values.push((name.to_ascii_lowercase(), value));
        }
    }
    Ok(values)
}

pub fn decode_status(rows: &[impl ScanRow], names: &[&str]) -> HashMap<String, f64> {
    rows.iter()
        .filter_map(|row| {
            let name = row.text("variable_name")?;
            let value = row.text("value")?;
            let canonical = names.iter().find(|n| n.eq_ignore_ascii_case(&name))?;
            Some(((*canonical).to_string(), value.trim().parse::<f64>().ok()?))
        })
        .collect()
}

#[derive(Clone)]
pub struct GlobalVariableReading {
    field: GlobalVariable,
    effective: Option<String>,
}

impl GlobalVariableReading {
    pub fn new(flavor: Flavor, name: &str, effective: Option<String>) -> Option<Self> {
        let field = global_variables(flavor).find(|field| field.name == name)?;
        effective
            .as_ref()
            .is_none_or(|value| value.len() <= MAX_NATIVE_SETTING_VALUE_BYTES)
            .then_some(Self { field, effective })
    }

    pub fn decode(flavor: Flavor, row: &impl NativeEvidenceRow) -> Result<Self> {
        let name = row.native_text("variable_name")?.filter(|value| !value.is_empty()).ok_or_else(invalid)?;
        Self::new(flavor, &name.to_ascii_lowercase(), row.native_text("value")?).ok_or_else(invalid)
    }

    pub fn project(&self) -> Option<Setting> {
        project_effective_value(&self.field, self.effective.as_deref())
    }

    pub fn into_observation(self) -> Option<SettingObservation> {
        let Self { field, effective } = self;
        let observation = SettingObservation {
            source: SOURCE.into(),
            namespace: NAMESPACE.into(),
            name: field.name.into(),
            scope: MeasurementScope::Server,
            nature: SettingNature::Configuration,
            value: None,
            value_in_use: effective,
            value_for_secondary: None,
            unit: field.unit.map(str::to_owned),
            native_context: Some(NAMESPACE.into()),
            native_source: None,
            pending_restart: None,
            native_is_default: None,
            default_source: default_source(&field),
            default_value: field.compiled_default.map(str::to_owned),
        };
        observation.is_valid().then_some(observation)
    }
}

fn default_source(field: &GlobalVariable) -> SettingDefaultSource {
    if field.compiled_default.is_some() { SettingDefaultSource::EngineSpec } else { SettingDefaultSource::Unknown }
}

/// MySQL and MariaDB each have variables and versions of their own, so their settings are saved in two formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum MysqlSettingsFormat {
    MysqlGlobalVariables,
    MariaDbGlobalVariables,
}

impl From<Flavor> for MysqlSettingsFormat {
    fn from(flavor: Flavor) -> Self {
        match flavor {
            Flavor::Mysql => Self::MysqlGlobalVariables,
            Flavor::Mariadb => Self::MariaDbGlobalVariables,
        }
    }
}

impl MysqlSettingsFormat {
    fn flavor(self) -> Flavor {
        match self {
            Self::MysqlGlobalVariables => Flavor::Mysql,
            Self::MariaDbGlobalVariables => Flavor::Mariadb,
        }
    }
}

impl OwnSettings for MysqlSettingsFormat {
    fn project(self, row: &SettingObservation) -> Option<Setting> {
        project(self.flavor(), row)
    }

    fn product_version(self, version: &str) -> Option<(&'static str, String)> {
        product_version(self.flavor(), version)
    }

    fn product_label(self, product: &ProductDescriptor, version: &str) -> String {
        culprit_mysql_portable::version::product_label(product, version)
    }

    /// The settings are saved in these formats on every service.
    fn platform(self) -> Option<Platform> {
        None
    }

    fn partition(self, read: &NativeReadContext) -> Option<&SourcePartition> {
        read.names_its_instance().then_some(&SourcePartition::Target)
    }

    /// Every row that this format has is one of the server's own settings.
    fn governs(self, _: &SettingObservation, _: Option<bool>) -> Option<bool> {
        Some(true)
    }
}

/// An admitted native reading has one effective value and may carry its product's declared default.
pub fn project(flavor: Flavor, row: &SettingObservation) -> Option<Setting> {
    if !row.is_valid() {
        return None;
    }
    let field = global_variables(flavor).find(|field| field.name == row.name)?;
    if row.source != SOURCE
        || row.namespace != NAMESPACE
        || row.scope != MeasurementScope::Server
        || row.nature != SettingNature::Configuration
        || row.native_context.as_deref() != Some(NAMESPACE)
        || row.native_source.is_some()
        || row.value.is_some()
        || row.value_for_secondary.is_some()
        || row.pending_restart.is_some()
        || row.native_is_default.is_some()
        || row.unit.as_deref() != field.unit
        || row.default_value.as_deref() != field.compiled_default
        || row.default_source != default_source(&field)
    {
        return None;
    }
    project_effective_value(&field, row.value_in_use.as_deref())
}

fn project_effective_value(field: &GlobalVariable, effective: Option<&str>) -> Option<Setting> {
    Some(Setting {
        name: field.name.into(),
        value: effective?.into(),
        default_value: field.compiled_default.map(str::to_owned),
        scope: "server".into(),
    })
}

pub fn product_version(flavor: Flavor, raw_version: &str) -> Option<(&'static str, String)> {
    let product = flavor.product();
    let version = culprit_mysql_portable::version::normalized(product, raw_version)?;
    Some((product.id, version.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_log_seconds_preserve_zero_and_fractional_milliseconds_without_guessing_invalid_values() {
        let threshold = |value: &str| {
            slow_log_threshold_ms(&[Setting {
                name: "long_query_time".into(),
                scope: "server".into(),
                value: value.into(),
                default_value: Some("10".into()),
            }])
        };
        assert_eq!(threshold("0"), Some(0.0));
        assert_eq!(threshold(" 0.000125 "), Some(0.125));
        for value in ["", "-1", "unknown", "NaN", "inf", "1e308"] {
            assert_eq!(threshold(value), None, "{value}");
        }
    }

    #[test]
    fn only_a_server_without_an_algorithm_leaves_its_pages_unchecked() {
        let checked = |scope: &str, value: &str| {
            page_checksums(&[Setting {
                name: PAGE_CHECKSUMS.into(),
                scope: scope.into(),
                value: value.into(),
                default_value: None,
            }])
        };
        for algorithm in ["crc32", "strict_crc32", "full_crc32", "innodb"] {
            assert_eq!(checked("server", algorithm), Some(true), "{algorithm}");
        }
        assert_eq!((checked("server", "none"), checked("server", "STRICT_NONE")), (Some(false), Some(false)));
        assert_eq!((checked("server", ""), checked("session", "none"), page_checksums(&[])), (None, None, None));
    }

    #[test]
    fn variable_set_query_enforces_closed_allowlist_at_runtime() {
        assert_eq!(
            VariableSet::Configuration.query(&["innodb_buffer_pool_size", "wsrep_on"]).unwrap(),
            "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('innodb_buffer_pool_size', 'wsrep_on')"
        );
        assert_eq!(
            VariableSet::Status.query(&["Uptime", "Performance_schema_digest_lost", "wsrep_ready"]).unwrap(),
            "SHOW GLOBAL STATUS WHERE Variable_name IN ('Uptime', 'Performance_schema_digest_lost', 'wsrep_ready')"
        );
        for set in [VariableSet::Configuration, VariableSet::Status] {
            assert!(set.query(&[]).is_err());
            for forbidden in ["", "password", "init_connect", r"var\", "a'b", "' OR 1=1 --"] {
                assert!(set.query(&[forbidden]).is_err(), "{forbidden} must be rejected at runtime");
            }
        }
        // Status-only names cannot be queried as configuration variables and vice versa.
        assert!(VariableSet::Configuration.query(&["Uptime"]).is_err());
        assert!(VariableSet::Status.query(&["innodb_buffer_pool_size"]).is_err());
    }

    #[test]
    fn extra_variable_allowlists_match_declared_consumers_without_overlap_or_drift() {
        use std::collections::BTreeSet;

        let config_base: BTreeSet<String> = all_setting_names().map(str::to_ascii_lowercase).collect();
        let mut config_extra = BTreeSet::new();
        for &name in EXTRA_CONFIGURATION_NAMES {
            assert!(
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "invalid configuration variable name: {name}"
            );
            let lower = name.to_ascii_lowercase();
            assert!(config_extra.insert(lower.clone()), "duplicate EXTRA_CONFIGURATION_NAMES entry: {name}");
            assert!(!config_base.contains(&lower), "EXTRA_CONFIGURATION_NAMES duplicates all_setting_names(): {name}");
        }
        let expected_config_extra: BTreeSet<String> = crate::scan::signals::SERVER_VARIABLE_NAMES
            .iter()
            .copied()
            .chain(["wsrep_on"])
            .filter(|name| !config_base.contains(&name.to_ascii_lowercase()))
            .map(str::to_ascii_lowercase)
            .collect();
        assert_eq!(config_extra, expected_config_extra, "EXTRA_CONFIGURATION_NAMES drifted from consumer lists");
        for &name in crate::scan::signals::SERVER_VARIABLE_NAMES {
            assert!(VariableSet::Configuration.query(&[name]).is_ok(), "missing config allowlist entry: {name}");
        }

        let status_base: BTreeSet<String> = STATUS
            .iter()
            .map(|spec| spec.name)
            .chain(MARIADB_GALERA_FIELDS.iter().copied())
            .map(str::to_ascii_lowercase)
            .collect();
        let mut status_extra = BTreeSet::new();
        for &name in EXTRA_STATUS_NAMES {
            assert!(
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "invalid status variable name: {name}"
            );
            let lower = name.to_ascii_lowercase();
            assert!(status_extra.insert(lower.clone()), "duplicate EXTRA_STATUS_NAMES entry: {name}");
            assert!(
                !status_base.contains(&lower),
                "EXTRA_STATUS_NAMES duplicates STATUS or MARIADB_GALERA_FIELDS: {name}"
            );
        }
        let expected_status_extra: BTreeSet<String> = crate::scan::pressure::STATUS_NAMES
            .iter()
            .copied()
            .chain(["Performance_schema_digest_lost"])
            .filter(|name| !status_base.contains(&name.to_ascii_lowercase()))
            .map(str::to_ascii_lowercase)
            .collect();
        assert_eq!(status_extra, expected_status_extra, "EXTRA_STATUS_NAMES drifted from consumer lists");
        for &name in crate::scan::pressure::STATUS_NAMES {
            assert!(VariableSet::Status.query(&[name]).is_ok(), "missing status allowlist entry: {name}");
        }
    }
}

#[cfg(test)]
mod observations;

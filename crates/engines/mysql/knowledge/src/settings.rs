//! Native SHOW GLOBAL VARIABLES metadata and projection for live and retained reads.

use std::collections::HashMap;

use culprit_model::{
    MeasurementScope, Result,
    catalog::{MAX_NATIVE_SETTING_VALUE_BYTES, Setting},
};

use crate::{
    invalid,
    operations::{GlobalVariable, global_variables},
    reads::{Flavor, NativeEvidenceRow, ScanRow},
};

pub const SOURCE: &str = "global-variables";
pub const NAMESPACE: &str = "global";
pub const MAX_ROWS: u32 = 23;

#[derive(Clone, Copy)]
pub enum VariableSet {
    Configuration,
    Status,
}

impl VariableSet {
    pub fn source(self) -> &'static str {
        match self {
            Self::Configuration => "global-variables",
            Self::Status => "global-status",
        }
    }

    /// Build a `SHOW GLOBAL VARIABLES/STATUS WHERE Variable_name IN (...)` statement for allowlisted ASCII names.
    pub fn query(self, names: &[&str]) -> String {
        debug_assert!(
            !names.is_empty()
                && names
                    .iter()
                    .all(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        );
        let kind = match self {
            Self::Configuration => "VARIABLES",
            Self::Status => "STATUS",
        };
        let list = names.iter().map(|n| format!("'{n}'")).collect::<Vec<_>>().join(", ");
        format!("SHOW GLOBAL {kind} WHERE Variable_name IN ({list})")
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

    pub fn into_parts(self) -> (GlobalVariable, Option<String>) {
        (self.field, self.effective)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DefaultProvenance {
    Compiled,
    Unknown,
    Native,
}

/// Original fields lent by the authenticated host row, with its common envelope already validated.
pub struct GlobalVariableFields<'a> {
    pub source: &'a str,
    pub namespace: &'a str,
    pub name: &'a str,
    pub scope: MeasurementScope,
    pub configuration: bool,
    pub effective: Option<&'a str>,
    pub unit: Option<&'a str>,
    pub context: Option<&'a str>,
    pub separate_values: bool,
    pub native_verdict: bool,
    pub default_value: Option<&'a str>,
    pub default_provenance: DefaultProvenance,
}

pub fn project(flavor: Flavor, row: GlobalVariableFields<'_>) -> Option<Setting> {
    let field = global_variables(flavor).find(|field| field.name == row.name)?;
    let provenance =
        if field.compiled_default.is_some() { DefaultProvenance::Compiled } else { DefaultProvenance::Unknown };
    if row.source != SOURCE
        || row.namespace != NAMESPACE
        || row.scope != MeasurementScope::Server
        || !row.configuration
        || row.context != Some(NAMESPACE)
        || row.separate_values
        || row.native_verdict
        || row.unit != field.unit
        || row.default_value != field.compiled_default
        || row.default_provenance != provenance
    {
        return None;
    }
    project_effective_value(&field, row.effective)
}

fn project_effective_value(field: &GlobalVariable, effective: Option<&str>) -> Option<Setting> {
    Some(Setting {
        name: field.name.into(),
        value: effective?.into(),
        default_value: field.compiled_default.map(str::to_owned),
        scope: "server".into(),
    })
}

pub fn product_id(flavor: Flavor) -> &'static str {
    match flavor {
        Flavor::Mysql => culprit_mysql_portable::PRIMARY_PRODUCT.id,
        Flavor::Mariadb => culprit_mysql_portable::MARIADB_PRODUCT.id,
    }
}

pub fn normalize_version(flavor: Flavor, raw_version: &str) -> Option<String> {
    fn canonical_number(value: &str) -> Option<u32> {
        let number = value.parse::<u32>().ok()?;
        (number.to_string() == value).then_some(number)
    }
    fn numeric_triplet(value: &str) -> Option<[u32; 3]> {
        let parts = value.split('.').collect::<Vec<_>>();
        if parts.len() != 3 {
            return None;
        }
        let version = [canonical_number(parts[0])?, canonical_number(parts[1])?, canonical_number(parts[2])?];
        (version[0] > 0).then_some(version)
    }
    fn build_suffix(value: &str) -> bool {
        !value.is_empty()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+' | b'~'))
    }
    match flavor {
        Flavor::Mysql => {
            if raw_version.to_ascii_lowercase().contains("mariadb") {
                return None;
            }
            let (numeric, suffix) =
                raw_version.split_once('-').map_or((raw_version, None), |(numeric, suffix)| (numeric, Some(suffix)));
            if suffix.is_some_and(|suffix| !build_suffix(suffix)) {
                return None;
            }
            numeric_triplet(numeric).map(|_| raw_version.to_owned())
        }
        Flavor::Mariadb => {
            let version = raw_version.strip_prefix("5.5.5-").unwrap_or(raw_version);
            let (numeric, suffix) = version.split_once("-MariaDB")?;
            numeric_triplet(numeric)?;
            if !suffix.is_empty() && (!suffix.starts_with('-') || !build_suffix(&suffix[1..])) {
                return None;
            }
            Some(version.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variable_set_query_escapes_backslashes_and_quotes() {
        assert_eq!(
            VariableSet::Configuration.query(&[r"var\", "a'b"]),
            r"SHOW GLOBAL VARIABLES WHERE Variable_name IN ('var\\', 'a''b')"
        );
    }
}

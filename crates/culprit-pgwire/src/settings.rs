//! Native `pg_settings` SQL builder and decoder, with an explicit allowlist and scope supplied by each provider.
use crate::{
    helpers::{flag, invalid, text},
    rows::Row,
};
use culprit_core::{MeasurementScope, Result, telemetry::*};

use crate::ArrayParameter;
use culprit_postgres_family_portable::read_sql::settings::{self, SettingRow};

pub fn query(names: &[&str], limit: usize) -> String {
    settings::query(names, u32::try_from(limit).unwrap_or(u32::MAX))
}

pub fn parameter<'a>(names: impl IntoIterator<Item = &'a str>) -> ArrayParameter {
    ArrayParameter::Text(names.into_iter().map(str::to_owned).collect())
}

pub fn decode_native<'a>(
    row: &Row,
    allowed: impl IntoIterator<Item = &'a str>,
    server_scope: MeasurementScope,
) -> Result<SettingObservation> {
    let name = text(row, "name")?;
    if !allowed.into_iter().any(|allowed| allowed == name) {
        return Err(invalid());
    }
    let optional = |alias| row.value(alias).ok_or_else(invalid).map(|value| value.map(str::to_owned));
    let native = SettingRow {
        name,
        setting: optional("setting")?,
        unit: optional("unit")?,
        boot_value: optional("boot_value")?,
        source: text(row, "source")?,
        context: text(row, "context")?,
        pending_restart: flag(row, "pending_restart")?,
    };
    let scope = native.scope(server_scope);
    let default_value = native.boot_value;
    let observation = SettingObservation {
        source: "pg_settings".into(),
        namespace: "pg_catalog.pg_settings".into(),
        name: native.name,
        scope,
        nature: SettingNature::Configuration,
        value: None,
        value_in_use: native.setting,
        value_for_secondary: None,
        unit: native.unit,
        native_context: Some(native.context),
        native_source: Some(native.source.clone()),
        pending_restart: Some(native.pending_restart),
        native_is_default: Some(native.source == "default"),
        default_source: if default_value.is_some() {
            SettingDefaultSource::NativeValue
        } else {
            SettingDefaultSource::Unknown
        },
        default_value,
    };
    if !observation.is_valid() {
        return Err(invalid());
    }
    Ok(observation)
}

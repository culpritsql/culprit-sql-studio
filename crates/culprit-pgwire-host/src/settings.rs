//! Native `pg_settings` SQL builder and decoder, with an explicit allowlist and scope supplied by each provider.
use crate::helpers::{flag, invalid, text};
use culprit_core::{MeasurementScope, Result, telemetry::*};
use culprit_pgwire::rows::Row;

use crate::ArrayParameter;
pub fn parameter<'a>(names: impl IntoIterator<Item = &'a str>) -> ArrayParameter {
    ArrayParameter::Text(names.into_iter().map(str::to_owned).collect())
}

pub fn decode_native<'a>(
    row: &Row,
    allowed: impl IntoIterator<Item = &'a str>,
    server_scope: MeasurementScope,
    classify_scope: fn(&str, &str, MeasurementScope) -> MeasurementScope,
) -> Result<SettingObservation> {
    let name = text(row, "name")?;
    if !allowed.into_iter().any(|allowed| allowed == name) {
        return Err(invalid());
    }
    let optional = |alias| row.value(alias).ok_or_else(invalid).map(|value| value.map(str::to_owned));
    let source = text(row, "source")?;
    let context = text(row, "context")?;
    let scope = classify_scope(&source, &context, server_scope);
    let default_value = optional("boot_value")?;
    let observation = SettingObservation {
        source: "pg_settings".into(),
        namespace: "pg_catalog.pg_settings".into(),
        name,
        scope,
        nature: SettingNature::Configuration,
        value: None,
        value_in_use: optional("setting")?,
        value_for_secondary: None,
        unit: optional("unit")?,
        native_context: Some(context),
        native_source: Some(source.clone()),
        pending_restart: Some(flag(row, "pending_restart")?),
        native_is_default: Some(source == "default"),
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

//! Native `pg_settings` SQL builder and decoder, with an explicit allowlist and scope supplied by each provider.
use crate::{
    helpers::{flag, invalid, text},
    rows::Row,
};
use culprit_core::{MeasurementScope, Result, telemetry::*};

pub fn query(names: &[&str], limit: usize) -> String {
    let names = names.iter().map(|name| format!("'{}'", name.replace('\'', "''"))).collect::<Vec<_>>().join(", ");
    format!(
        "SELECT name, setting, unit, boot_val, source, context, pending_restart FROM pg_catalog.pg_settings WHERE name IN ({names}) ORDER BY name LIMIT {limit}"
    )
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
    let source = text(row, "source")?;
    let context = text(row, "context")?;
    let scope =
        if source == "session" || matches!(context.as_str(), "user" | "superuser" | "backend" | "superuser-backend") {
            MeasurementScope::Session
        } else {
            server_scope
        };
    let default_value = row.text("boot_val");
    let observation = SettingObservation {
        source: "pg_settings".into(),
        namespace: "pg_catalog.pg_settings".into(),
        name,
        scope,
        nature: SettingNature::Configuration,
        value: None,
        value_in_use: row.text("setting"),
        value_for_secondary: None,
        unit: row.text("unit"),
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

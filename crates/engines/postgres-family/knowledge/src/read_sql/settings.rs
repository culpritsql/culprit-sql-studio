//! Settings interpreted from the original session and server scope.

use culprit_model::MeasurementScope;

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
    pub fn scope(&self, server_scope: MeasurementScope) -> MeasurementScope {
        scope(&self.source, &self.context, server_scope)
    }
}

pub fn scope(source: &str, context: &str, server_scope: MeasurementScope) -> MeasurementScope {
    if source == "session" || matches!(context, "user" | "superuser" | "backend" | "superuser-backend") {
        MeasurementScope::Session
    } else {
        server_scope
    }
}

pub fn query(names: &[&str], limit: usize) -> String {
    // Bind the allowlist as text[] in the provider. No names become SQL text.
    let limit = super::bounded_rows(u32::try_from(limit).unwrap_or(u32::MAX))
        .min(u32::try_from(names.len()).unwrap_or(u32::MAX));
    format!(
        "SELECT name,setting,unit,boot_val AS boot_value,source,context,pending_restart
        FROM pg_catalog.pg_settings WHERE name=ANY($1::text[]) ORDER BY name LIMIT {limit}"
    )
}

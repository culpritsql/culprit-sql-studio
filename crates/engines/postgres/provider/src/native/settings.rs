//! Bind PostgreSQL settings observations to their held read and capture envelopes.
use super::*;
use culprit_postgres_knowledge::family::settings::SettingRow;
use culprit_postgres_knowledge::settings::SELECTED;

mod scan;
pub(crate) use scan::{CollectedSettings, scan};

pub fn capture_rows() -> u32 {
    SELECTED.rows() as u32
}

pub fn capture_query(limit: usize) -> String {
    SELECTED.sql(limit)
}

pub(crate) fn capture_parameter() -> culprit_pgwire_host::ArrayParameter {
    parameter(SELECTED.names())
}

pub(crate) fn parameter(names: impl IntoIterator<Item = &'static str>) -> culprit_pgwire_host::ArrayParameter {
    culprit_pgwire_host::ArrayParameter::Text(names.into_iter().map(str::to_owned).collect())
}

pub(crate) fn decode(row: &Row) -> Result<SettingRow> {
    SELECTED.decode(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::MeasurementScope;
    #[test]
    fn capture_allowlist_excludes_credentials_and_retains_native_scope_and_units() {
        let sql = capture_query(1000);
        assert!(sql.contains("name=ANY($1::text[])"));
        let culprit_pgwire_host::ArrayParameter::Text(names) = capture_parameter() else {
            panic!("settings bind a text array");
        };
        assert!(names.iter().any(|name| name == "track_io_timing"));
        for excluded in ["primary_conninfo", "password"] {
            assert!(!sql.contains(excluded));
            assert!(!names.iter().any(|name| name.contains(excluded)));
        }
        let row = Row::from_fields(
            [
                ("name", Some("work_mem")),
                ("setting", Some("4096")),
                ("unit", Some("kB")),
                ("boot_value", Some("4096")),
                ("source", Some("session")),
                ("context", Some("user")),
                ("pending_restart", Some("f")),
            ]
            .into_iter()
            .map(|(key, value)| (key.into(), value.map(str::to_owned))),
        );
        let original = decode(&row).unwrap();
        let scope = original.scope(MeasurementScope::Server);
        assert_eq!(scope, MeasurementScope::Session);
        assert_eq!(original.unit.as_deref(), Some("kB"));
        assert_eq!(original.boot_value.as_deref(), Some("4096"));
        let setting = culprit_postgres_knowledge::family::settings::project(
            culprit_postgres_knowledge::family::settings::NAMESPACE,
            scope,
            &original.name,
            original.setting.as_deref(),
            original.unit.as_deref(),
            original.boot_value.as_deref(),
        )
        .unwrap();
        assert_eq!(setting.value, "4MB");
    }
}

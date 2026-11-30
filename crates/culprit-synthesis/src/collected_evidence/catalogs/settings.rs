use super::*;
use culprit_core::{DerivedContextIssue as Issue, Engine, MeasurementScope};

/// The same native-to-Setting mapping is used by scans, retained analysis and historical comparisons.
pub fn project(original: &dyn OriginalProjection, value: &SettingObservation) -> std::result::Result<Setting, Issue> {
    project_with_role_filter(original, value, false)
}

fn has_qualified_server_partition(source: &CollectionDescription) -> bool {
    matches!(source.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
        || source.observation.snapshot_acquisition_context().is_some_and(|ctx| {
            matches!(ctx.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
        })
}

/// Companion catalog projection into check snapshots withholds primary-only PostgreSQL maintenance settings on standbys.
pub(super) fn project_for_checks(
    original: &dyn OriginalProjection,
    value: &SettingObservation,
) -> std::result::Result<Option<Setting>, Issue> {
    if original
        .source()
        .observation
        .snapshot_settings_context()
        .is_some_and(|ctx| ctx.format == NativeSettingsFormat::PostgresSettings)
    {
        if !value.is_valid() || value.nature == SettingNature::Unknown {
            return Err(Issue::PartialCatalog);
        }
        if value.scope == MeasurementScope::Server && !has_qualified_server_partition(original.source()) {
            return Err(Issue::UnqualifiedCatalogScope);
        }
        let ctx = original.source().observation.snapshot_settings_context().ok_or(Issue::PartialCatalog)?;
        if !ctx.is_valid_for(original.source().target.engine()) {
            return Err(Issue::PartialCatalog);
        }
        if value.nature != SettingNature::Configuration {
            return Err(Issue::PartialCatalog);
        }
        let writable = original.source().observation.snapshot_acquisition_context().and_then(|c| c.database_writable);
        // Ensure raw value/unit is valid before applying role filter so malformed rows still mark PartialCatalog.
        if value.to_postgres_setting().is_none() {
            return Err(Issue::PartialCatalog);
        }
        return Ok(value.to_postgres_setting_for_role(writable));
    }
    if original.source().target.engine() == Engine::Sqlite
        && value.is_valid()
        && value.namespace == "main.file"
        && value.scope == MeasurementScope::Database
        && matches!(value.nature, SettingNature::Measurement | SettingNature::State)
    {
        return Ok(None);
    }
    project_with_role_filter(original, value, true).map(Some)
}

fn project_with_role_filter(
    original: &dyn OriginalProjection,
    value: &SettingObservation,
    _for_checks: bool,
) -> std::result::Result<Setting, Issue> {
    if !value.is_valid() || value.nature == SettingNature::Unknown {
        return Err(Issue::PartialCatalog);
    }
    if value.scope == MeasurementScope::Server && !has_qualified_server_partition(original.source()) {
        return Err(Issue::UnqualifiedCatalogScope);
    }
    let engine = original.source().target.engine();
    if let Some(context) = original.source().observation.snapshot_settings_context() {
        if !context.is_valid_for(engine) {
            return Err(Issue::PartialCatalog);
        }
        return context.project(value).ok_or(Issue::PartialCatalog);
    }
    match engine {
        Engine::Mssql => {
            if !matches!(
                value.namespace.as_str(),
                "sys.databases"
                    | "sys.database_scoped_configurations"
                    | "sys.configurations"
                    | "sys.database_query_store_options"
            ) {
                return Err(Issue::PartialCatalog);
            }
            value.to_mssql_setting().ok_or(Issue::PartialCatalog)
        }
        Engine::Yugabyte => value.to_yugabyte_setting().ok_or(Issue::PartialCatalog),
        Engine::Sqlite => {
            if value.namespace != "main.file" || value.scope != MeasurementScope::Database {
                return Err(Issue::PartialCatalog);
            }
            if value.nature != SettingNature::Configuration {
                return Err(Issue::PartialCatalog);
            }
            let raw = value.value.as_ref().ok_or(Issue::PartialCatalog)?;
            Ok(Setting {
                name: value.name.clone(),
                value: raw.clone(),
                default_value: value.default_value.clone(),
                scope: "database".into(),
            })
        }
        Engine::Postgres | Engine::Mysql | Engine::Clickhouse => Err(Issue::UnqualifiedCatalogScope),
    }
}

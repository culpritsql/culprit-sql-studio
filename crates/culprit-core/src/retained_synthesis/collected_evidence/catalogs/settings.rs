use super::{
    CollectionDescription, NativeSettingsFormat, OriginalProjection, Setting, SettingNature, SettingObservation,
    SourcePartition,
};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::native_operations;
use crate::{DerivedContextIssue as Issue, EngineId, MeasurementScope};

/// The same native-to-Setting mapping is used by scans, retained analysis and historical comparisons.
pub fn project(
    original: &dyn OriginalProjection<NativeProjection>,
    value: &SettingObservation,
) -> std::result::Result<Setting, Issue> {
    project_with_owner(original, value, original.source().target.engine())
}

fn has_qualified_server_partition(source: &CollectionDescription) -> bool {
    matches!(source.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
        || source.observation.snapshot_acquisition_context().is_some_and(|ctx| {
            matches!(ctx.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
        })
}

/// Companion catalog projection into check snapshots withholds primary-only PostgreSQL maintenance settings on standbys.
pub(super) fn project_for_checks(
    original: &dyn OriginalProjection<NativeProjection>,
    value: &SettingObservation,
    engine: EngineId,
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
        if !ctx.is_valid_for(engine.clone()) {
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
    if let Some(setting) = declared_setting(original, value, &engine, true)? {
        return Ok(setting);
    }
    project_with_owner(original, value, engine).map(Some)
}

pub(crate) fn project_with_owner(
    original: &dyn OriginalProjection<NativeProjection>,
    value: &SettingObservation,
    engine: EngineId,
) -> std::result::Result<Setting, Issue> {
    if !value.is_valid() || value.nature == SettingNature::Unknown {
        return Err(Issue::PartialCatalog);
    }
    if value.scope == MeasurementScope::Server && !has_qualified_server_partition(original.source()) {
        return Err(Issue::UnqualifiedCatalogScope);
    }
    if let Some(context) = original.source().observation.snapshot_settings_context() {
        if !context.is_valid_for(engine) {
            return Err(Issue::PartialCatalog);
        }
        return context.project(value).ok_or(Issue::PartialCatalog);
    }
    if let Some(setting) = declared_setting(original, value, &engine, false)? {
        return setting.ok_or(Issue::PartialCatalog);
    }
    match engine.as_str() {
        "mssql" => {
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
        "yugabyte" => value.to_yugabyte_setting().ok_or(Issue::PartialCatalog),
        _ => Err(Issue::UnqualifiedCatalogScope),
    }
}

fn declared_setting(
    original: &dyn OriginalProjection<NativeProjection>,
    setting: &SettingObservation,
    owner: &EngineId,
    for_checks: bool,
) -> std::result::Result<Option<Option<Setting>>, Issue> {
    let source = original.source();
    if &source.target.engine() != owner || !setting.is_valid() {
        return Err(Issue::PartialCatalog);
    }
    super::super::native_operations::project_declared_setting(source, setting, for_checks)
        .map_err(|_| Issue::PartialCatalog)
}

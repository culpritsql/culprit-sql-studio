//! Catalog and settings policies for live scans and retained reads.

use super::Mssql;
use crate::engines::{NativeCatalogPolicy, NativeRetainedSettings, NativeSettings, PlainSettingProjection};
use crate::telemetry::NativeSettingsFormat;
use culprit_mssql::resources::pool::settings;
use culprit_protocol::{NativeReadContext, SourcePartition};

impl NativeCatalogPolicy for Mssql {}

impl NativeSettings for Mssql {
    fn project(
        &self,
        format: NativeSettingsFormat,
        observation: &culprit_protocol::settings::SettingObservation,
    ) -> Option<culprit_model::catalog::Setting> {
        format.mssql_format().and_then(|_| culprit_mssql::catalog::settings::project_observation(observation))
    }

    fn product_version(&self, format: NativeSettingsFormat, version: &str) -> Option<(&'static str, String)> {
        Some((culprit_mssql_portable::PRIMARY_PRODUCT.id, format.mssql_format()?.normalize_version(version)?))
    }

    fn product_label(
        &self,
        format: NativeSettingsFormat,
        product: &culprit_model::products::ProductDescriptor,
        version: &str,
    ) -> String {
        format
            .mssql_format()
            .and_then(|local| local.deployment()?.hosted_product())
            .map_or_else(|| format!("{} {version}", product.label), str::to_owned)
    }

    fn partition<'a>(&self, format: NativeSettingsFormat, read: &'a NativeReadContext) -> Option<&'a SourcePartition> {
        format.mssql_format()?.partition_of(read)
    }

    fn claims_source(&self, source: &str) -> bool {
        source == culprit_mssql::resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE
    }

    fn permits_source(&self, source: &str, subject: &culprit_protocol::CollectionSubject) -> bool {
        culprit_mssql::resources::pool::settings::permits_pool_source(source, subject)
    }

    fn accepts(
        &self,
        source: &crate::telemetry::CollectionDescription,
        row: &culprit_protocol::settings::SettingObservation,
    ) -> bool {
        settings::setting_fits_source(row, source)
    }
}

impl NativeRetainedSettings for Mssql {
    fn plain_projection(&self) -> Option<PlainSettingProjection> {
        Some(culprit_mssql::catalog::settings::project_observation)
    }

    fn supplies_evidence(&self, setting: &culprit_protocol::settings::SettingObservation, subject: &str) -> bool {
        culprit_mssql::catalog::settings::SettingsCatalog::recorded(setting).is_some_and(|catalog| {
            culprit_mssql::config_check::subjects::includes_field(subject, catalog, &setting.name)
        })
    }
}

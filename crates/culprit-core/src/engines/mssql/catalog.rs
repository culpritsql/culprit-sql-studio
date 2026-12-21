//! Catalog and settings policies for live scans and retained reads.

use super::Mssql;
use crate::engines::{NativeCatalogPolicy, NativeRetainedSettings, NativeSettings, PlainSettingProjection};

impl NativeCatalogPolicy for Mssql {
    fn permits_table_index_advice(&self, snapshot: &crate::SnapshotDraft, schema: &str, table: &str) -> bool {
        crate::analysis::checks::mssql::missing_index::candidates::permits_table_advice(snapshot, schema, table)
    }

    fn optimizer_candidates(
        &self,
        source: crate::ResolvedSnapshot<'_>,
        plans: culprit_model::engine_access::CheckPlans<'_>,
        findings: &culprit_check_kit::index_findings::links::CatalogLinks<'_>,
    ) -> Vec<culprit_model::reports::advice::IndexCandidate> {
        crate::analysis::checks::mssql::missing_index::advisor::candidates(source, plans, findings)
    }
}

impl NativeSettings for Mssql {
    fn project(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        observation: &culprit_protocol::settings::SettingObservation,
    ) -> Option<culprit_model::catalog::Setting> {
        format.mssql_format().and_then(|_| culprit_mssql::catalog::settings::project_observation(observation))
    }

    fn product_version(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        version: &str,
    ) -> Option<(&'static str, String)> {
        Some((culprit_mssql_portable::PRIMARY_PRODUCT.id, format.mssql_format()?.normalize_version(version)?))
    }

    fn product_label(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        product: &culprit_model::products::ProductDescriptor,
        version: &str,
    ) -> String {
        format
            .mssql_format()
            .and_then(|local| local.deployment()?.hosted_product())
            .map_or_else(|| format!("{} {version}", product.label), str::to_owned)
    }

    fn uses_execution_partition(&self) -> bool {
        true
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
        source.mssql_accepts_setting(row)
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

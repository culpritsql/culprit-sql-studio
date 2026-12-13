//! A setting from one client session cannot establish a database or server observation.
//! Keep raw observations available even when their scope precludes advice or historical comparison.
use super::Configurations;
use crate::original_projection::{
    ExportProjection, OriginalProjection,
    catalog::{CatalogSource, ReadOwner},
    state::{SnapshotRow, complete_catalog},
};
use culprit_model::{EngineId, MeasurementScope, catalog::Setting, derived_diagnosis::DerivedContextIssue as Issue};
use culprit_protocol::{
    RetainedRecord, SourcePartition,
    settings::{SettingNature, SettingObservation},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SettingUse {
    Advice,
    History,
}

/// Native formats own decoding, applicability to a role, and exclusion of non-configuration rows.
pub trait SettingSource: CatalogSource {
    /// Only a completed native acquisition with a supported decoder can feed a standalone report.
    fn has_settings_acquisition(&self) -> bool;

    fn project_setting(&self, value: &SettingObservation, purpose: SettingUse) -> Result<Option<Setting>, Issue>;
}

pub fn project(
    source: &impl SettingSource,
    value: &SettingObservation,
    owner: &EngineId,
    purpose: SettingUse,
) -> Result<Option<Setting>, Issue> {
    if &source.target().engine() != owner
        || !value.is_valid()
        || value.nature == SettingNature::Unknown
        || matches!(value.scope, MeasurementScope::Session | MeasurementScope::Unknown)
    {
        return Err(Issue::PartialCatalog);
    }
    if value.scope == MeasurementScope::Server {
        let scope = source.catalog_scope().ok_or(Issue::UnqualifiedCatalogScope)?;
        let local = matches!(scope.partition, SourcePartition::InstanceLocal { .. }) && scope.partition.is_qualified();
        if !local
            && !matches!(scope.owner, Some(ReadOwner::CatalogAcquisition(context)) if context.has_qualified_local_owner())
        {
            return Err(Issue::UnqualifiedCatalogScope);
        }
    }
    source.project_setting(value, purpose)
}

impl Configurations {
    pub(super) fn read<Row: RetainedRecord>(
        original: &dyn OriginalProjection<ExportProjection<Row>>,
        owner: &EngineId,
    ) -> Result<Self, Issue>
    where
        Row::Source: SettingSource,
        SettingObservation: SnapshotRow<Row>,
    {
        if !complete_catalog(original) {
            return Err(Issue::PartialCatalog);
        }
        let source = original.source();
        let mut settings = Self::default();
        for (position, row) in original.records().iter().enumerate() {
            let (_, value) = SettingObservation::read(source, &row.row().record).ok_or(Issue::PartialCatalog)?;
            match value.nature {
                SettingNature::State | SettingNature::Measurement => continue,
                SettingNature::Unknown => return Err(Issue::PartialCatalog),
                SettingNature::Configuration => {}
            }
            let setting = project(source, value, owner, SettingUse::History)?.ok_or(Issue::PartialCatalog)?;
            settings.record(position, &value.source, &value.namespace, &value.name, value.scope, setting)?;
        }
        Ok(settings)
    }
}

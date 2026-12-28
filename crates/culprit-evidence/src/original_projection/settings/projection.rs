//! What a session or its login chose cannot establish a database or server observation.
//! Keep raw observations available even when their scope precludes advice or historical comparison.
use super::{Configurations, ReadByBoth};
use crate::original_projection::{
    OriginalProjection,
    catalog::{CatalogSource, ReadOwner},
    state::SnapshotRow,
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
    // A session can choose its own value, so the one that we got is no advice about all of them. But if the server's
    // configuration gave it to us and it changes, somebody changed the server.
    let is_no_advice = value.scope == MeasurementScope::Session && purpose == SettingUse::Advice;
    if &source.target().engine() != owner
        || !value.is_valid()
        || value.nature == SettingNature::Unknown
        || value.scope == MeasurementScope::Unknown
        || is_no_advice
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
    // An option can be present in a complete read without having a value
    // in the current mode. Keep its identity for the roster check. Neither
    // a default nor a value on just one side can establish a change.
    if purpose == SettingUse::History
        && value.value.is_none()
        && value.value_in_use.is_none()
        && value.value_for_secondary.is_none()
    {
        return Ok(None);
    }
    source.project_setting(value, purpose)
}

impl Configurations {
    pub(super) fn read<Row: RetainedRecord>(
        original: &OriginalProjection<'_, Row>,
        groups: &ReadByBoth<'_>,
        owner: &EngineId,
    ) -> Result<Self, Issue>
    where
        Row::Source: SettingSource,
        SettingObservation: SnapshotRow<Row>,
    {
        let source = original.source();
        let mut settings = Self::default();
        for (position, row) in original.records().iter().enumerate() {
            let (group, value) = SettingObservation::read(source, &row.row().record).ok_or(Issue::PartialCatalog)?;
            if !groups.contains(group) {
                continue;
            }
            match value.nature {
                SettingNature::State | SettingNature::Measurement => continue,
                SettingNature::Unknown => return Err(Issue::PartialCatalog),
                SettingNature::Configuration => {}
            }
            let setting = project(source, value, owner, SettingUse::History)?;
            settings.record(position, &value.source, &value.namespace, &value.name, value.scope, setting)?;
        }
        Ok(settings)
    }
}

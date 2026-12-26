//! One inventory for declared reads, recorded snapshots and scheduled captures.
use crate::{CollectionStop, RetainedPointFamily, SnapshotStreams, TelemetryStream};
use culprit_model::Result;
use serde::{Deserialize, Serialize};
use std::mem::discriminant;
use ts_rs::TS;

/// Reads name their native dataset under a fixed key. A recorded capture uses
/// the installed native roster as its namespace instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[ts(export_to = "protocol/")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct DeclaredDataset<D> {
    pub native: D,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[ts(rename = "Dataset", export_to = "protocol/")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum DatasetFields<D> {
    StatementCounters,
    StatementDefinitions,
    Sequences,
    Cleanup,
    Operational,
    Replication,
    Settings,
    CurrentRequestWork,
    ReadableSecondaryRecovery,
    NativeFailures,
    Jobs,
    Tables,
    ForeignKeys,
    Columns,
    Statistics,
    Indexes,
    CheckConstraints,
    MaintenanceProgress,
    Objects,
    Triggers,
    Partitions,
    RetainedPlans,
    /// The binding chooses the externally tagged native namespace.
    #[serde(untagged)]
    Native(D),
}

impl<D> DatasetFields<D> {
    /// Structural observations that can support an independent catalog analysis.
    pub fn supports_standalone_catalog(&self) -> bool {
        self.is_catalog() && !matches!(self, Self::Settings | Self::Objects)
    }

    /// Catalogs that are read in the order of their object IDs, so that a capture can go on where one before it stopped.
    pub fn is_read_in_parts(&self) -> bool {
        matches!(
            self,
            Self::Tables
                | Self::Indexes
                | Self::Columns
                | Self::Statistics
                | Self::ForeignKeys
                | Self::CheckConstraints
                | Self::Objects
                | Self::Triggers
                | Self::Partitions
        )
    }

    /// What an analysis takes the objects and settings of its time from. Settings have their own evaluator and object
    /// definitions can contribute context.
    pub const CATALOGS: [Self; 11] = [
        Self::Tables,
        Self::Indexes,
        Self::Columns,
        Self::Statistics,
        Self::ForeignKeys,
        Self::CheckConstraints,
        Self::Triggers,
        Self::Partitions,
        Self::Sequences,
        Self::Settings,
        Self::Objects,
    ];

    pub fn is_catalog(&self) -> bool {
        Self::CATALOGS.iter().any(|catalog| discriminant(catalog) == discriminant(self))
    }

    /// Engine-neutral retained plan definitions shared across providers.
    pub const fn is_portable_retained_plans(&self) -> bool {
        matches!(self, Self::RetainedPlans)
    }

    /// Narrow the installed native roster to one owner without using a wire name.
    /// A shared dataset is unchanged. An unrelated native owner has no projection.
    pub fn try_map_native<N>(self, project: impl FnOnce(D) -> Option<N>) -> Option<DatasetFields<N>> {
        Some(match self {
            Self::StatementCounters => DatasetFields::StatementCounters,
            Self::StatementDefinitions => DatasetFields::StatementDefinitions,
            Self::Sequences => DatasetFields::Sequences,
            Self::Cleanup => DatasetFields::Cleanup,
            Self::Operational => DatasetFields::Operational,
            Self::Replication => DatasetFields::Replication,
            Self::Settings => DatasetFields::Settings,
            Self::CurrentRequestWork => DatasetFields::CurrentRequestWork,
            Self::ReadableSecondaryRecovery => DatasetFields::ReadableSecondaryRecovery,
            Self::NativeFailures => DatasetFields::NativeFailures,
            Self::Jobs => DatasetFields::Jobs,
            Self::Tables => DatasetFields::Tables,
            Self::ForeignKeys => DatasetFields::ForeignKeys,
            Self::Columns => DatasetFields::Columns,
            Self::Statistics => DatasetFields::Statistics,
            Self::Indexes => DatasetFields::Indexes,
            Self::CheckConstraints => DatasetFields::CheckConstraints,
            Self::MaintenanceProgress => DatasetFields::MaintenanceProgress,
            Self::Objects => DatasetFields::Objects,
            Self::Triggers => DatasetFields::Triggers,
            Self::Partitions => DatasetFields::Partitions,
            Self::RetainedPlans => DatasetFields::RetainedPlans,
            Self::Native(native) => DatasetFields::Native(project(native)?),
        })
    }

    /// Place an engine's own dataset in its host's union, where every one of them has a place.
    pub fn map_native<N>(self, place: impl FnOnce(D) -> N) -> DatasetFields<N> {
        self.try_map_native(|native| Some(place(native))).expect("this projection always answers")
    }
}

impl<D> DatasetFields<DeclaredDataset<D>> {
    pub const fn declared(native: D) -> Self {
        Self::Native(DeclaredDataset { native })
    }
}

/// The owner supplies only the rules for the datasets it adds.
pub trait NativeDatasetRules: Copy {
    fn validate_plain_subject(self, subject: &crate::CollectionSubject) -> Result<()>;
    fn streams(self) -> &'static [TelemetryStream];
    fn permits_plain_capture(self) -> bool;
    fn retained_point_family(self) -> Option<RetainedPointFamily>;
}

impl<D: Serialize> DatasetFields<D> {
    /// Stable external name derived from the same typed identity used in saved captures.
    pub fn qualified_name(self) -> Result<String> {
        match serde_json::to_value(self)
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?
        {
            serde_json::Value::String(name) => Ok(name),
            serde_json::Value::Object(owner) if owner.len() == 1 => {
                let (engine, name) = owner
                    .into_iter()
                    .next()
                    .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
                Ok(format!(
                    "{engine}.{}",
                    name.as_str().ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?
                ))
            }
            _ => Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
}

impl<D: NativeDatasetRules> SnapshotStreams for DatasetFields<D> {
    fn snapshot_streams(&self) -> &'static [TelemetryStream] {
        self.streams()
    }
}

impl<D: NativeDatasetRules> DatasetFields<D> {
    pub fn stream(self) -> TelemetryStream {
        self.streams()[0]
    }
    pub fn streams(self) -> &'static [TelemetryStream] {
        match self {
            Self::StatementCounters
            | Self::Sequences
            | Self::Cleanup
            | Self::Operational
            | Self::CurrentRequestWork
            | Self::ReadableSecondaryRecovery
            | Self::NativeFailures
            | Self::Jobs
            | Self::Tables
            | Self::Statistics
            | Self::Indexes
            | Self::MaintenanceProgress => &[TelemetryStream::OperationalSamples],
            Self::Replication => &[TelemetryStream::ReplicationSamples],
            Self::Settings => &[TelemetryStream::SettingObservations],
            Self::StatementDefinitions
            | Self::ForeignKeys
            | Self::Columns
            | Self::CheckConstraints
            | Self::Objects
            | Self::Triggers
            | Self::Partitions
            | Self::RetainedPlans => &[TelemetryStream::ObjectDefinitions],
            Self::Native(native) => native.streams(),
        }
    }
    /// The two questions about one running request, each with the request in the header of its capture.
    pub fn follows_a_request(self) -> bool {
        matches!(self, Self::CurrentRequestWork | Self::MaintenanceProgress)
    }

    pub fn permits_plain_capture(self) -> bool {
        match self {
            Self::Jobs | Self::MaintenanceProgress | Self::CurrentRequestWork => false,
            Self::Native(native) => native.permits_plain_capture(),
            _ => true,
        }
    }

    pub fn retained_point_family(self) -> Option<RetainedPointFamily> {
        use RetainedPointFamily::*;
        match self {
            Self::Operational | Self::Cleanup | Self::Replication | Self::MaintenanceProgress => Some(Commit),
            Self::StatementCounters | Self::StatementDefinitions | Self::RetainedPlans => Some(Statement),
            Self::Native(native) => native.retained_point_family(),
            _ => None,
        }
    }
}

impl<D> From<crate::CatalogDefinitionKind> for DatasetFields<D> {
    fn from(kind: crate::CatalogDefinitionKind) -> Self {
        use crate::CatalogDefinitionKind;
        match kind {
            CatalogDefinitionKind::Columns => Self::Columns,
            CatalogDefinitionKind::ForeignKeys => Self::ForeignKeys,
            CatalogDefinitionKind::Checks
            | CatalogDefinitionKind::UnvalidatedChecks
            | CatalogDefinitionKind::UnvalidatedConstraints => Self::CheckConstraints,
            CatalogDefinitionKind::Objects => Self::Objects,
            CatalogDefinitionKind::Triggers => Self::Triggers,
            CatalogDefinitionKind::Partitions => Self::Partitions,
            CatalogDefinitionKind::Statistics => Self::Statistics,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DatasetFields, DeclaredDataset};

    #[test]
    fn every_catalog_but_settings_and_objects_has_an_analysis_of_its_own() {
        type Dataset = DatasetFields<DeclaredDataset<String>>;
        let (alone, context): (Vec<_>, Vec<_>) =
            Dataset::CATALOGS.into_iter().partition(DatasetFields::supports_standalone_catalog);
        assert_eq!((alone.len(), context), (9, vec![Dataset::Settings, Dataset::Objects]));
        for other in [Dataset::Operational, Dataset::Jobs, Dataset::declared("tables".into())] {
            assert!(!other.is_catalog() && !other.supports_standalone_catalog(), "{other:?}");
        }
    }

    #[test]
    fn a_native_name_cannot_impersonate_a_shared_dataset() {
        type Dataset = DatasetFields<DeclaredDataset<String>>;
        let shared = Dataset::Jobs;
        let native = Dataset::declared("jobs".into());
        for (value, json) in [(shared, r#""jobs""#), (native, r#"{"native":"jobs"}"#)] {
            assert_eq!(serde_json::to_string(&value).unwrap(), json);
            assert_eq!(serde_json::from_str::<Dataset>(json).unwrap(), value);
        }
        assert!(serde_json::from_str::<Dataset>(r#"{"native":"jobs","unused":true}"#).is_err());
    }
}

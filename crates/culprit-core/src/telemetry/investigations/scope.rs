//! Native execution cost has a resource scope; a shared snapshot never invents an activity population.
use super::{
    CollectionDescription, CollectionTarget, Deserialize, Result, Serialize, SourceReadExecutionScope, TS, invalid,
};
use crate::telemetry::valid_key;
use crate::telemetry::{DiagnosticScope, RecordedExecutionFocus, SnapshotDataset, SourceObservation};
use culprit_model::SharedResourceIdentity;
use culprit_protocol::{CollectionSubject, SourcePartition};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum RecipeCostScope {
    Activity(DiagnosticScope),
    RecordedExecution(DiagnosticScope),
    NativeRead(SourceReadExecutionScope),
    SharedResource { target: SharedResourceIdentity, partition: SourcePartition, source: String },
}

impl From<DiagnosticScope> for RecipeCostScope {
    fn from(scope: DiagnosticScope) -> Self {
        Self::Activity(scope)
    }
}

impl RecipeCostScope {
    pub fn from_diagnostic(original: &DiagnosticScope, selector: &super::RecipeSelector) -> Self {
        if RecordedExecutionFocus::selector_for_scope(original).as_ref() == Some(selector) {
            Self::RecordedExecution(original.clone())
        } else {
            Self::Activity(original.clone())
        }
    }

    pub fn from_shared(owner: &CollectionDescription) -> Result<Self> {
        let CollectionTarget::Shared(target) = &owner.target else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        Ok(Self::SharedResource {
            target: target.clone(),
            partition: owner.partition.clone(),
            source: owner.source.clone(),
        })
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::RecordedExecution(scope) => RecordedExecutionFocus::selector_for_scope(scope).is_some(),
            Self::Activity(scope) => scope.is_valid() && scope.target.database().is_some(),
            Self::NativeRead(scope) => scope.is_valid(),
            Self::SharedResource { target, partition, source } => {
                target.is_valid()
                    && valid_key(source)
                    && partition.is_valid_for(&CollectionTarget::Shared(target.clone()))
                    && matches!(partition, SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) }
                        if member == target)
            }
        }
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        culprit_protocol::capture_digest(&("recipe-cost-scope-v1", self))
    }

    pub fn target(&self) -> CollectionTarget {
        match self {
            Self::Activity(scope) | Self::RecordedExecution(scope) => scope.target.clone(),
            Self::NativeRead(scope) => scope.target(),
            Self::SharedResource { target, .. } => CollectionTarget::Shared(target.clone()),
        }
    }

    pub fn subject(&self) -> CollectionSubject {
        match self {
            Self::Activity(_) | Self::RecordedExecution(_) => CollectionSubject::Database,
            Self::NativeRead(scope) => scope.subject(),
            Self::SharedResource { target, .. } => CollectionSubject::Shared { resource: target.clone() },
        }
    }

    pub fn as_activity(&self) -> Option<&DiagnosticScope> {
        match self {
            Self::Activity(scope) => Some(scope),
            Self::SharedResource { .. } | Self::NativeRead(_) | Self::RecordedExecution(_) => None,
        }
    }

    pub fn partition(&self) -> &SourcePartition {
        match self {
            Self::Activity(scope) | Self::RecordedExecution(scope) => &scope.partition,
            Self::NativeRead(scope) => scope.partition(),
            Self::SharedResource { partition, .. } => partition,
        }
    }

    pub fn source(&self) -> Option<&str> {
        match self {
            Self::Activity(scope) | Self::RecordedExecution(scope) => Some(&scope.source),
            Self::NativeRead(_) => None,
            Self::SharedResource { source, .. } => Some(source),
        }
    }

    pub fn native_epoch(&self) -> Option<&str> {
        match self {
            Self::Activity(scope) | Self::RecordedExecution(scope) => scope.native_epoch.as_deref(),
            Self::NativeRead(scope) => scope.partition().native_epoch(),
            Self::SharedResource { partition: SourcePartition::InstanceLocal { epoch, .. }, .. } => epoch.as_deref(),
            Self::SharedResource { .. } => None,
        }
    }

    /// Compare the authority source, not a different source's cost-counter payload or later result dataset.
    pub fn matches_source(&self, source: &CollectionDescription) -> bool {
        if !self.is_valid() || !source.partition_is_consistent() {
            return false;
        }
        match self {
            Self::Activity(expected) | Self::RecordedExecution(expected) => {
                source.diagnostic_scope().is_ok_and(|current| current.same_scope(expected))
            }
            Self::NativeRead(expected) => SourceReadExecutionScope::context_from_source(source)
                .is_ok_and(|context| expected.matches_context(&context)),
            Self::SharedResource { target, partition, source: expected } => {
                source.target == CollectionTarget::Shared(target.clone())
                    && source.partition == *partition
                    && source.source == *expected
                    && matches!(
                        &source.observation,
                        SourceObservation::Snapshot { snapshot, header: None, scope: None }
                            if snapshot.is_valid() && snapshot.dataset == SnapshotDataset::Operational
                    )
            }
        }
    }
}

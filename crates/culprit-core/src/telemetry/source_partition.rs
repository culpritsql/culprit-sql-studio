//! A source declares whether facts belong to its target or one connected native compute member. Routing intent,
//! replica role and observation clocks never supply member identity or a native process/counter generation.
use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum SourcePartition {
    /// The source-owned target namespace. This does not establish a physical compute member.
    Target,
    InstanceLocal {
        member: Option<SharedResourceIdentity>,
        /// A source-owned native generation, separate from replica role and collector ownership epochs.
        epoch: Option<String>,
    },
}

impl SourcePartition {
    pub fn is_valid_for(&self, target: &CollectionTarget) -> bool {
        target.is_valid()
            && self.has_valid_shape()
            && match self {
                Self::Target => true,
                Self::InstanceLocal { member, .. } => {
                    !matches!(target, CollectionTarget::ConfiguredConnection(_))
                        && member.as_ref().is_none_or(|member| member.engine == target.engine())
                }
            }
    }

    pub(super) fn has_valid_shape(&self) -> bool {
        match self {
            Self::Target => true,
            Self::InstanceLocal { member, epoch } => {
                member.as_ref().is_none_or(|member| {
                    member.is_valid() && matches!(member.kind, SharedResourceKind::Instance | SharedResourceKind::Node)
                }) && epoch.as_deref().is_none_or(valid_key)
            }
        }
    }

    /// Only a declared target namespace or a known member and native generation can establish continuity.
    pub fn is_qualified(&self) -> bool {
        match self {
            Self::Target => true,
            Self::InstanceLocal { member, epoch } => member.is_some() && epoch.is_some(),
        }
    }

    /// A native restart remains the same member; two unidentified members never establish equality.
    pub fn same_member(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Target, Self::Target) => true,
            (Self::InstanceLocal { member: Some(left), .. }, Self::InstanceLocal { member: Some(right), .. }) => {
                left.telemetry_id().ok().zip(right.telemetry_id().ok()).is_some_and(|(left, right)| left == right)
            }
            _ => false,
        }
    }

    pub fn native_epoch(&self) -> Option<&str> {
        match self {
            Self::Target => None,
            Self::InstanceLocal { epoch, .. } => epoch.as_deref(),
        }
    }
}

#[cfg(feature = "telemetry")]
impl CollectionDescription {
    /// Structural native-instance census ownership; storage authenticity and selected-source admission stay separate.
    pub fn has_qualified_instance_activity(&self) -> bool {
        let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &self.observation else {
            return false;
        };
        let CollectionTarget::Shared(instance) = &self.target else { return false };
        let SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch) } = &self.partition else {
            return false;
        };
        instance.kind == SharedResourceKind::Instance
            && instance == member
            && self.partition.is_valid_for(&self.target)
            && frame.is_valid()
            && frame.scope == crate::MeasurementScope::Server
            && frame.population == ActivityPopulation::UserSessionsCurrentRequestsAndBlockers
            && frame.database_writable.is_none()
            && frame.epoch.as_ref() == Some(epoch)
    }

    pub fn is_partition_qualified(&self) -> bool {
        !matches!(self.target, CollectionTarget::ConfiguredConnection(_))
            && self.partition.is_valid_for(&self.target)
            && self.partition.is_qualified()
    }

    /// Contradictory observation carriers are invalid independently of native interpretation.
    pub(super) fn has_conflicting_observation_shape(&self) -> bool {
        matches!(
            &self.observation,
            SourceObservation::Snapshot {
                header: Some(
                    SnapshotCaptureHeader::Acquisition { .. }
                        | SnapshotCaptureHeader::FocusedRequest(_)
                        | SnapshotCaptureHeader::LocalResource { .. }
                ),
                scope: Some(_),
                ..
            } | SourceObservation::PagedSnapshot {
                header: None | Some(PagedCaptureHeader::Acquisition { .. }),
                scope: Some(_),
                ..
            } | SourceObservation::Activity { header: None, scope: Some(_), .. }
                | SourceObservation::EventHistory { scope: Some(_), .. }
                | SourceObservation::SampleHistory { header: SampleHistoryHeader::BoundedSource { .. }, scope: None }
        )
    }

    /// An unknown local member preserves partial native points. It cannot publish complete current heads,
    /// authorize absence, or provide a stable native definition/history namespace.
    pub fn partition_is_consistent(&self) -> bool {
        if matches!(self.target, CollectionTarget::ConfiguredConnection(_))
            || matches!(self.observation, SourceObservation::CollectorConnection(_))
            || self.source == COLLECTOR_CONNECTION_SOURCE
        {
            return matches!(&self.observation, SourceObservation::CollectorConnection(header) if header.matches_source(self));
        }
        if let Some(range) = self.observation.file_feed_range() {
            return self.source == range.source_id()
                && self.observation.covers_request()
                && self.partition.is_valid_for(&self.target)
                && matches!((&self.target, &self.partition), (CollectionTarget::Shared(owner),
                    SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) }) if owner == member);
        }
        if !self.partition.is_valid_for(&self.target) {
            return false;
        }
        if self.has_conflicting_observation_shape() {
            return false;
        }
        if let Some(valid) = super::snapshot_acquisition::source_is_consistent(self) {
            return valid;
        }
        if self.observation.activity().is_some_and(|frame| frame.scope == crate::MeasurementScope::Server) {
            return self.has_qualified_instance_activity();
        }
        if let SourceObservation::SampleHistory { header, scope: Some(scope) } = &self.observation {
            return scope.is_valid_sample_scope(self, header);
        }
        if self.source == MSSQL_READABLE_RESOURCE_HISTORY_SOURCE {
            return false;
        }
        if let SourceObservation::Snapshot { snapshot, header: None, scope: Some(scope) } = &self.observation {
            return scope.scope_partition_is_consistent(self, snapshot);
        }
        if mssql_pool_operational_candidate(self) {
            return false;
        }
        let dataset_verdict = match self.observation.collection() {
            TelemetryCollection::Snapshot(SnapshotDataset::Mssql(dataset)) => dataset.partition_verdict(self),
            TelemetryCollection::Snapshot(SnapshotDataset::Mysql(dataset)) => dataset.partition_verdict(),
            _ => None,
        };
        if let Some(valid) = dataset_verdict {
            return valid;
        }
        if let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::LocalResource { .. }),
            scope: None,
        } = &self.observation
        {
            return local_resource_header_is_valid(snapshot)
                && (!snapshot.dataset.is_mssql_database_catalog()
                    || (super::mssql::supports_database_local_catalog_owner(self.target.engine())
                        && matches!(&self.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
                            if member.kind == SharedResourceKind::Instance)))
                && self.target.database().is_some()
                && matches!(&self.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
                && self.partition.is_qualified();
        }
        if let SourceObservation::Activity {
            snapshot,
            header: Some(ActivityCaptureHeader::SourceRead(header)),
            scope,
        } = &self.observation
        {
            return self.observation.covers_request()
                && scope
                    .as_ref()
                    .is_some_and(|scope| scope.is_valid_activity_source_read_source(self, snapshot, header))
                && header.execution.target == self.target
                && header.execution.partition == self.partition
                && header.execution.database_writable == snapshot.database_writable;
        }
        if let Some(header) = self.observation.source_read_header() {
            let Some(question) = self.observation.source_read_question() else { return false };
            let Ok(scope) = SourceReadExecutionScope::from_context(question, &header.execution) else {
                return false;
            };
            let header_valid = match &self.observation {
                SourceObservation::Snapshot {
                    header: Some(SnapshotCaptureHeader::SourceRead(_)),
                    scope: Some(_),
                    ..
                } => self.observation.covers_request(),
                SourceObservation::PagedSnapshot {
                    snapshot,
                    header: Some(PagedCaptureHeader::SourceRead(header)),
                    scope: Some(_),
                } => {
                    snapshot.is_valid()
                        && question.accepts_dataset(snapshot.dataset)
                        && valid_digest(&header.focus_key)
                        && same_time(&snapshot.observed_from, &header.execution.observed_from)
                }
                _ => false,
            };
            return header_valid && self.partition == SourcePartition::Target && scope.matches_target(&self.target);
        }
        if let SourceObservation::QueryHistory(history) = &self.observation
            && history.acquisition_owner.as_ref().is_some_and(|owner| {
                self.partition != SourcePartition::Target || owner.target != self.target || !history.is_valid()
            })
        {
            return false;
        }
        if let SourceObservation::Activity {
            snapshot,
            header: Some(ActivityCaptureHeader::FocusedBlocking { result }),
            ..
        } = &self.observation
        {
            return self.observation.covers_request()
                && result.is_valid_source(self, snapshot)
                && matches!(&self.partition, SourcePartition::InstanceLocal { epoch, .. } if epoch == &snapshot.epoch);
        }
        if let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { result, .. })),
            scope: None,
        } = &self.observation
        {
            return self.observation.covers_request() && result.is_valid_source(self, snapshot);
        }
        if let SourceObservation::DerivedDiagnosis(description) = &self.observation {
            // Reuse the original partition, including explicit uncertainty; local synthesis grants no native work.
            return self.source == crate::derived_diagnosis::DERIVED_DIAGNOSIS_SOURCE && description.is_valid();
        }
        if let SourceObservation::Diagnostics(description) = &self.observation
            && (!description.is_valid()
                || description
                    .scope_bindings
                    .values()
                    .any(|scope| scope.target.telemetry_id().ok() != self.target.telemetry_id().ok()))
        {
            return false;
        }
        if let (
            SourcePartition::InstanceLocal { epoch, .. },
            SourceObservation::Activity { snapshot: frame, header: None, scope: None },
        ) = (&self.partition, &self.observation)
            && epoch != &frame.epoch
        {
            return false;
        }
        if self.is_partition_qualified() {
            return true;
        }
        if self.observation.collection() == TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures)
            && super::mssql::supports_unidentified_member_database_events(&self.target, &self.partition, &self.source)
        {
            return true;
        }
        let partial = |coverage: &StateSourceCoverage| {
            !coverage.complete_scope
                && matches!(
                    coverage.state,
                    crate::SourceState::Partial | crate::SourceState::Unavailable | crate::SourceState::NotApplicable
                )
        };
        match &self.observation {
            SourceObservation::Activity { snapshot: frame, header: None, scope: None } => partial(&frame.coverage),
            SourceObservation::Snapshot { snapshot: frame, header: None, scope: None } => {
                frame.sources.iter().all(partial)
            }
            SourceObservation::PagedSnapshot { header: None, scope: None, .. } => true,
            _ => false,
        }
    }
}

#[cfg(all(test, feature = "telemetry"))]
mod tests;

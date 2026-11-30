//! A source declares whether facts belong to its target or one connected native compute member. Routing intent,
//! replica role and observation clocks never supply member identity or a native process/counter generation.
use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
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
        match self {
            Self::Target => target.is_valid(),
            Self::InstanceLocal { member, epoch } => {
                target.is_valid()
                    && !matches!(target, CollectionTarget::ConfiguredConnection(_))
                    && member.as_ref().is_none_or(|member| {
                        member.is_valid()
                            && member.engine == target.engine()
                            && matches!(member.kind, SharedResourceKind::Instance | SharedResourceKind::Node)
                    })
                    && epoch.as_deref().is_none_or(valid_key)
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
        let SourceObservation::Activity(frame) = &self.observation else { return false };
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

    /// An unknown local member preserves partial native points. It cannot publish complete current heads,
    /// authorize absence, or provide a stable native definition/history namespace.
    pub fn partition_is_consistent(&self) -> bool {
        if matches!(self.target, CollectionTarget::ConfiguredConnection(_))
            || matches!(self.observation, SourceObservation::CollectorConnection(_))
            || self.source == COLLECTOR_CONNECTION_SOURCE
        {
            return matches!(&self.observation, SourceObservation::CollectorConnection(header) if header.matches_source(self));
        }
        if !self.partition.is_valid_for(&self.target) {
            return false;
        }
        if let Some(valid) = super::snapshot_acquisition::source_is_consistent(self) {
            return valid;
        }
        if self.observation.activity().is_some_and(|frame| frame.scope == crate::MeasurementScope::Server) {
            return self.has_qualified_instance_activity();
        }
        use crate::facts::{EngineFact, MssqlFact, MysqlFact, PostgresFact};
        if matches!(
            &self.observation,
            SourceObservation::EngineSnapshot { scope, .. }
                if matches!(scope, EngineFact::Mssql(MssqlFact::MssqlPoolCurrentScope { .. }))
        ) {
            return mssql_pool_current_authority(self).is_ok_and(|authority| authority.is_some());
        }
        if mssql_pool_operational_candidate(self) {
            return false;
        }
        if self.observation.collection() == TelemetryCollection::Snapshot(SnapshotDataset::WaitCounters)
            && matches!(&self.target, CollectionTarget::Shared(pool) if pool.engine == crate::Engine::Mssql && pool.kind == SharedResourceKind::Pool)
        {
            return false;
        }
        if self.observation.collection() == TelemetryCollection::Snapshot(SnapshotDataset::ProcessCpu) {
            return cpu_profile_header_is_valid(self);
        }
        if self.observation.collection() == TelemetryCollection::Snapshot(SnapshotDataset::NumaNodes) {
            return numa_node_header_is_valid(self);
        }
        if let SourceObservation::EngineSamples(scope) = &self.observation {
            return match scope {
                EngineFact::Mssql(MssqlFact::MssqlReadableResources(history)) => history.matches_source(self),
                EngineFact::Mssql(MssqlFact::MssqlManagedInstanceResourcesScope(history)) => {
                    history.matches_source(self)
                }
                _ => false,
            };
        }
        if self.source == MSSQL_READABLE_RESOURCE_HISTORY_SOURCE {
            return false;
        }
        if self.observation.collection() == TelemetryCollection::Snapshot(SnapshotDataset::SuspectPages) {
            return suspect_page_context(self).is_ok();
        }
        if self.observation.collection() == TelemetryCollection::Snapshot(SnapshotDataset::DatabasePerformanceCounters)
        {
            return database_performance_context(self).is_ok();
        }
        if self.observation.collection() == TelemetryCollection::Snapshot(SnapshotDataset::BackupHistory)
            && !matches!(
                &self.observation,
                SourceObservation::EngineSnapshot { scope, .. }
                    if matches!(scope, EngineFact::Mssql(MssqlFact::BackupHistoryScope { .. }))
            )
        {
            return false;
        }
        if matches!(
            &self.observation,
            SourceObservation::EngineSnapshot { scope, .. }
                if matches!(scope, EngineFact::Mssql(MssqlFact::BackupHistoryScope { .. }))
        ) {
            return backup_history_context(self).is_ok();
        }
        if matches!(&self.observation, SourceObservation::Snapshot(snapshot) if snapshot.dataset == SnapshotDataset::PageWaitTargets)
        {
            return false;
        }
        if let SourceObservation::LocalResource { snapshot, .. } = &self.observation {
            return local_resource_header_is_valid(snapshot)
                && (!snapshot.dataset.is_mssql_database_catalog()
                    || (self.target.engine() == crate::Engine::Mssql
                        && matches!(&self.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
                            if member.kind == SharedResourceKind::Instance)))
                && self.target.database().is_some()
                && matches!(&self.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
                && self.partition.is_qualified();
        }
        if let SourceObservation::MetadataLockContext { snapshot, execution, result, .. } = &self.observation {
            return self.observation.covers_request()
                && result.is_valid_source(self, snapshot)
                && execution.target == self.target
                && execution.partition == self.partition
                && execution.database_writable == snapshot.database_writable;
        }
        if let Some(execution) = self.observation.execution_context() {
            let Some(question) = self
                .observation
                .snapshot()
                .map(|snapshot| snapshot.dataset)
                .or(match &self.observation {
                    SourceObservation::PagedSourceRead { snapshot, .. } => Some(snapshot.dataset),
                    _ => None,
                })
                .and_then(SourceReadQuestion::for_dataset)
            else {
                return false;
            };
            let Ok(scope) = SourceReadExecutionScope::from_context(question, execution) else {
                return false;
            };
            let header_valid = match &self.observation {
                SourceObservation::SourceRead { .. } => self.observation.covers_request(),
                SourceObservation::PagedSourceRead { snapshot, focus_key, .. } => {
                    snapshot.is_valid()
                        && SourceReadQuestion::for_dataset(snapshot.dataset).is_some()
                        && valid_digest(focus_key)
                        && same_time(&snapshot.observed_from, &execution.observed_from)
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
        if let SourceObservation::EngineSnapshot { snapshot, scope } = &self.observation {
            match scope {
                EngineFact::Postgres(PostgresFact::TimescaleJobsScope { metadata }) => {
                    return metadata.matches_source(self, snapshot);
                }
                EngineFact::Mysql(MysqlFact::MysqlEventsScope { metadata }) => {
                    return metadata.matches_source(self, snapshot);
                }
                EngineFact::Mssql(MssqlFact::MssqlAgentJobsScope { metadata }) => {
                    return metadata.matches_source(self, snapshot);
                }
                EngineFact::Mssql(MssqlFact::PageWaitTargetsScope { database_writable, original_activity }) => {
                    if !self.observation.covers_request()
                        || self.target.database().is_none()
                            && (database_writable.is_some() || original_activity.is_some())
                    {
                        return false;
                    }
                }
                EngineFact::Mssql(MssqlFact::PageTaskHoldersScope { focus, .. }) => {
                    return self.observation.covers_request()
                        && self.target == focus.participant.target
                        && self.partition == focus.participant.partition
                        && matches!(
                            (&focus.page.native_key, snapshot.sources.as_slice()),
                            (NativeRecordIdentity::Operational { source, .. }, [coverage]) if coverage.source == *source
                        )
                        && matches!(
                            self.partition,
                            SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }
                        );
                }
                EngineFact::Mssql(MssqlFact::PageWaitWritersScope { focus, .. }) => {
                    let original = &focus.waiter.participant;
                    return self.observation.covers_request()
                        && self.target == original.target
                        && self.partition == original.partition
                        && matches!(
                            self.partition,
                            SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }
                        );
                }
                EngineFact::Mssql(MssqlFact::MssqlPoolSettingsScope { .. }) => {
                    if mssql_pool_settings_membership(self).is_err() {
                        return false;
                    }
                }
                EngineFact::Mssql(MssqlFact::MssqlReplicationScope { .. }) => {
                    if mssql_replication_scope(self).is_err() {
                        return false;
                    }
                }
                EngineFact::Mssql(MssqlFact::TableMemoryScope { .. }) => {
                    if table_memory_context(self).is_err() {
                        return false;
                    }
                }
                EngineFact::Mssql(MssqlFact::ColumnstoreRowgroupsScope { .. }) => {
                    if columnstore_rowgroup_context(self).is_err() {
                        return false;
                    }
                }
                EngineFact::Mssql(MssqlFact::FullTextPopulationsScope { .. }) => {
                    if full_text_population_context(self).is_err() {
                        return false;
                    }
                }
                EngineFact::Mssql(MssqlFact::CacheEntryMemoryScope { focus })
                    if !focus.is_valid()
                        || focus.context.target != self.target
                        || focus.context.partition != self.partition
                        || !snapshot.is_valid()
                        || snapshot.dataset != SnapshotDataset::CacheEntryMemory
                        || ObservationBounds::new(&focus.context.observed_until, &snapshot.observed_from).is_none() =>
                {
                    return false;
                }
                _ => {}
            }
        }
        if let SourceObservation::FocusedBlocking { snapshot, result } = &self.observation {
            return result.is_valid_source(self, snapshot)
                && matches!(&self.partition, SourcePartition::InstanceLocal { epoch, .. } if epoch == &snapshot.epoch);
        }
        if let SourceObservation::MaintenanceProgress { snapshot, result }
        | SourceObservation::CurrentRequestWork { snapshot, result, .. } = &self.observation
        {
            return result.is_valid_source(self, snapshot);
        }
        if self.observation.collection() == TelemetryCollection::Snapshot(SnapshotDataset::GroupReplication)
            && (!matches!(
                &self.observation,
                SourceObservation::EngineSnapshot { scope, .. }
                    if matches!(scope, EngineFact::Mysql(MysqlFact::GroupReplicationScope { .. }))
            ) || group_replication_context(self).is_err())
        {
            return false;
        }
        if self.observation.collection() == TelemetryCollection::Snapshot(SnapshotDataset::Galera)
            && (!matches!(
                &self.observation,
                SourceObservation::EngineSnapshot { scope, .. }
                    if matches!(scope, EngineFact::Mysql(MysqlFact::GaleraScope { .. }))
            ) || galera_context(self).is_err())
        {
            return false;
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
        if let (SourcePartition::InstanceLocal { epoch, .. }, SourceObservation::Activity(frame)) =
            (&self.partition, &self.observation)
            && epoch != &frame.epoch
        {
            return false;
        }
        if self.is_partition_qualified() {
            return true;
        }
        if self.observation.collection() == TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures)
            && self.source == MSSQL_DATABASE_EVENTS_SOURCE
            && matches!(
                (&self.target, &self.partition),
                (
                    CollectionTarget::Database(database),
                    SourcePartition::InstanceLocal { member: None, epoch: Some(_) }
                ) if database.engine == crate::Engine::Mssql && database.incarnation.is_some()
            )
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
            SourceObservation::Activity(frame) => partial(&frame.coverage),
            SourceObservation::Snapshot(frame) => frame.sources.iter().all(partial),
            SourceObservation::EngineSnapshot {
                snapshot: frame,
                scope: EngineFact::Mssql(MssqlFact::PageWaitTargetsScope { .. }),
            } => frame.sources.iter().all(partial),
            SourceObservation::PagedSnapshot(_) => true,
            _ => false,
        }
    }
}

#[cfg(all(test, feature = "telemetry"))]
mod tests;

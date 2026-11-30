//! Read ownership does not establish the execution origin or lifetime represented by retained native counters.
use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct NativeReadContext {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    /// Bounds of the retained native observations. They are not counter lifetimes or acquisition-cost measurements.
    pub observed_from: String,
    pub observed_until: String,
    /// Native updateability observed on this connection. It grants no permission to execute a change.
    pub database_writable: Option<bool>,
}

impl NativeReadContext {
    /// Native Activity header bounds and source ownership only. The caller authenticates the original capture
    /// and its rows independently; this does not grant native admission or a request generation.
    #[cfg(feature = "telemetry")]
    pub fn from_activity(source: &CollectionDescription) -> Result<Self> {
        let native = source.observation.activity().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        if !source.partition_is_consistent() || !native.is_valid() || native.coverage.source != source.source {
            return Err(CollectionStop::InvalidPage.error());
        }
        let context = Self {
            target: source.target.clone(),
            partition: source.partition.clone(),
            observed_from: native.observed_from.clone(),
            observed_until: native.observed_until.clone(),
            database_writable: native.database_writable,
        };
        if !context.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(context)
    }

    /// Exact known owner/updateability and ordered native observation bounds. Matching endpoints do not prove that the
    /// process, role or participant remained continuously unchanged between those observations.
    pub fn matches_earlier_scope(&self, original: &Self) -> bool {
        self.same_qualified_owner(original)
            && ObservationBounds::new(&original.observed_until, &self.observed_from).is_some()
    }

    /// Confirm one already-acquired read owner while preserving its original start. This is neither data
    /// namespace qualification nor permission to run a source question on that member.
    #[cfg(feature = "telemetry")]
    pub fn completes_read(&self, original: &Self) -> bool {
        self.same_qualified_owner(original)
            && same_time(&self.observed_from, &original.observed_from)
            && ObservationBounds::new(&original.observed_until, &self.observed_until).is_some()
    }

    fn same_qualified_owner(&self, original: &Self) -> bool {
        self.has_qualified_local_owner()
            && original.has_qualified_local_owner()
            && original.database_writable.is_some()
            && self.target == original.target
            && self.partition == original.partition
            && self.database_writable == original.database_writable
    }

    #[cfg(feature = "telemetry")]
    pub fn from_snapshot(source: &CollectionDescription) -> Result<Self> {
        let snapshot = source.observation.snapshot().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        if !source.partition_is_consistent() || !snapshot.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        let context = Self {
            target: source.target.clone(),
            partition: source.partition.clone(),
            observed_from: snapshot.observed_from.clone(),
            observed_until: snapshot.observed_until.clone(),
            database_writable: match &source.observation {
                SourceObservation::EngineSnapshot {
                    scope:
                        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope {
                            authority, ..
                        }),
                    ..
                } => Some(authority.before.database_writable),
                SourceObservation::EngineSnapshot {
                    scope:
                        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolSettingsScope {
                            membership, ..
                        }),
                    ..
                } => Some(membership.database_writable),
                SourceObservation::LocalResource { database_writable, .. }
                | SourceObservation::EngineSnapshot {
                    scope:
                        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlReplicationScope {
                            database_writable,
                            ..
                        }),
                    ..
                }
                | SourceObservation::EngineSnapshot {
                    scope:
                        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPagesScope {
                            database_writable,
                            ..
                        }),
                    ..
                }
                | SourceObservation::EngineSnapshot {
                    scope:
                        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::DatabasePerformanceCountersScope {
                            database_writable,
                            ..
                        }),
                    ..
                }
                | SourceObservation::EngineSnapshot {
                    scope:
                        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::BackupHistoryScope {
                            database_writable,
                            ..
                        }),
                    ..
                }
                | SourceObservation::EngineSnapshot {
                    scope:
                        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::ColumnstoreRowgroupsScope {
                            database_writable,
                            ..
                        }),
                    ..
                }
                | SourceObservation::EngineSnapshot {
                    scope:
                        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FullTextPopulationsScope {
                            database_writable,
                            ..
                        }),
                    ..
                }
                | SourceObservation::EngineSnapshot {
                    scope:
                        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope {
                            database_writable, ..
                        }),
                    ..
                } => Some(*database_writable),
                SourceObservation::EngineSnapshot {
                    scope:
                        crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::TimescaleJobsScope {
                            metadata, ..
                        }),
                    ..
                } => metadata.database_writable,
                SourceObservation::EngineSnapshot {
                    scope: crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MysqlEventsScope { metadata, .. }),
                    ..
                } => Some(metadata.database_writable),
                SourceObservation::MaintenanceProgress { result, .. }
                | SourceObservation::CurrentRequestWork { result, .. } => result.database_writable,
                SourceObservation::EngineSnapshot {
                    scope:
                        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                            database_writable,
                            ..
                        }),
                    ..
                }
                | SourceObservation::EngineSnapshot {
                    scope:
                        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWritersScope {
                            database_writable,
                            ..
                        }),
                    ..
                }
                | SourceObservation::EngineSnapshot {
                    scope:
                        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageTaskHoldersScope {
                            database_writable,
                            ..
                        }),
                    ..
                } => *database_writable,
                _ => None,
            },
        };
        if !context.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(context)
    }

    #[cfg(feature = "telemetry")]
    pub fn from_investigation_description(source: &CollectionDescription) -> Result<Self> {
        match &source.observation {
            SourceObservation::SourceRead { execution, .. } | SourceObservation::PagedSourceRead { execution, .. } => {
                if !source.partition_is_consistent() || !execution.is_valid() {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(execution.as_ref().clone())
            }
            SourceObservation::Activity(_)
            | SourceObservation::FocusedBlocking { .. }
            | SourceObservation::MetadataLockContext { .. } => Self::from_activity(source),
            SourceObservation::EngineSnapshot {
                scope: crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result, .. }),
                ..
            } => {
                let mut context = Self::from_snapshot(source)?;
                if !matches!(source.target, CollectionTarget::Shared(_)) {
                    context.database_writable = result.focus.participant().database_writable;
                }
                Ok(context)
            }
            SourceObservation::EngineSnapshot {
                scope:
                    crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedCompilationAdmissionScope {
                        result,
                        ..
                    }),
                ..
            } => {
                let mut context = Self::from_snapshot(source)?;
                if !matches!(source.target, CollectionTarget::Shared(_)) {
                    context.database_writable = result.focus.database_writable;
                }
                Ok(context)
            }
            SourceObservation::FocusedRequestMemory { result, .. } => {
                let mut context = Self::from_snapshot(source)?;
                context.database_writable = result.focus.database_writable;
                Ok(context)
            }
            SourceObservation::EngineSnapshot {
                scope: crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::CacheEntryMemoryScope { .. }),
                ..
            } => {
                let mut context = Self::from_snapshot(source)?;
                context.database_writable = Some(true);
                Ok(context)
            }
            _ => Self::from_snapshot(source),
        }
    }

    pub fn is_valid(&self) -> bool {
        self.target.is_valid()
            && !matches!(self.target, CollectionTarget::ConfiguredConnection(_))
            && self.partition.is_valid_for(&self.target)
            && self.observed_from.len() <= 64
            && self.observed_until.len() <= 64
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
    }

    pub fn has_qualified_local_owner(&self) -> bool {
        self.is_valid()
            && matches!(self.partition, SourcePartition::InstanceLocal { .. })
            && self.partition.is_qualified()
    }

    /// Exact source-owned local database/member/generation, without requiring a globally portable namespace.
    /// The authenticated source owns the native epoch (including local recovery identity where needed).
    /// This proves neither role continuity, historical execution ownership nor authority for a new action.
    pub fn same_local_database_owner(&self, other: &Self) -> bool {
        self.has_qualified_local_owner()
            && other.has_qualified_local_owner()
            && self.target.database().is_some()
            && self.target == other.target
            && self.partition == other.partition
    }

    /// Bind a point to this original native instance, epoch and read interval. Endpoint agreement does not
    /// establish continuous ownership or capacity between reads.
    pub fn contains_instance_point(
        &self,
        engine: crate::Engine,
        instance_id: &str,
        epoch: &str,
        observed_at: &str,
    ) -> bool {
        let (
            CollectionTarget::Shared(owner),
            SourcePartition::InstanceLocal { member: Some(member), epoch: Some(original_epoch) },
        ) = (&self.target, &self.partition)
        else {
            return false;
        };
        self.has_qualified_local_owner()
            && owner == member
            && owner.engine == engine
            && owner.kind == SharedResourceKind::Instance
            && owner.telemetry_id().is_ok_and(|original| original == instance_id)
            && original_epoch == epoch
            && ObservationBounds::new(&self.observed_from, &self.observed_until)
                .is_some_and(|bounds| bounds.contains(observed_at))
    }

    /// Cache identity for one observed native request; it grants neither admission nor incident attribution.
    #[cfg(feature = "telemetry")]
    pub fn request_key(&self, actor: &ActivityKey, statement: &NativeIdentity) -> Option<String> {
        if !self.has_qualified_local_owner() || !actor.is_valid() || actor.request.is_none() || !statement.is_valid() {
            return None;
        }
        serde_json::to_vec(&(
            self.target.telemetry_id().ok()?,
            &self.partition,
            self.database_writable,
            actor,
            statement,
        ))
        .ok()
        .map(|bytes| digest(&bytes))
    }
}

#[cfg(all(test, feature = "telemetry"))]
pub(super) mod tests;

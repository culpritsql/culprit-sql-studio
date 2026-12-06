//! Independently authenticated originals attach once, after the scan's native owner has settled.
pub(crate) mod mssql;
pub(crate) mod mysql;

use culprit_core::{
    Result, SnapshotDraft as Snapshot,
    telemetry::{CapturedOperationalRead, DeliveryProblem, memory_clerk_candidate},
};

#[cfg(feature = "collector")]
use culprit_core::telemetry::{CachedRuntimeRead, CachedRuntimeReadOrigin};

pub(crate) enum CapturedScanEvidence {
    #[cfg(feature = "collector")]
    Multiple(Vec<Self>),
    SourceAcquisition(culprit_core::RecordedSourceAcquisition),
    #[cfg(feature = "collector")]
    NumaNodes(Box<CapturedOperationalRead>),
    #[cfg(feature = "collector")]
    ProcessCpu(Box<CapturedOperationalRead>),
    #[cfg(feature = "collector")]
    IndexConfiguration(Box<CapturedOperationalRead>),
    #[cfg(feature = "collector")]
    IndexedViews(Box<CapturedOperationalRead>),
    #[cfg(feature = "collector")]
    ChangeCapture {
        family: culprit_core::telemetry::MssqlChangeCaptureFamily,
        read: Box<CapturedOperationalRead>,
    },
    #[cfg(all(test, feature = "collector"))]
    RuntimeFragments(Box<culprit_core::telemetry::CapturedQueryHistoryRead>),
    #[cfg(all(test, feature = "collector"))]
    QueryWaitFragments(Box<culprit_core::telemetry::CapturedQueryHistoryRead>),
    #[cfg(feature = "collector")]
    ManagedInstanceResources(Box<culprit_core::telemetry::CapturedManagedInstanceResourceRead>),
    #[cfg(feature = "collector")]
    CachedRuntime(Box<CachedRuntimeRead>),
    MemoryClerks(Box<CapturedOperationalRead>),
    TempdbMetadataMemory(Box<CapturedOperationalRead>),
    TableMemory(Box<CapturedOperationalRead>),
    GroupReplication(Box<CapturedOperationalRead>),
    Galera(Box<CapturedOperationalRead>),
    #[cfg(feature = "collector")]
    PoolSettings(Box<culprit_core::telemetry::CapturedPoolSettingsRead>),
    FullTextPopulations(Box<CapturedOperationalRead>),
    DatabasePerformanceCounters(Box<CapturedOperationalRead>),
    HyperscaleLogComponents(Box<CapturedOperationalRead>),
}
impl CapturedScanEvidence {
    pub(crate) fn source_acquisition(original: culprit_core::RecordedSourceAcquisition) -> Result<Self> {
        if let culprit_core::RecordedSourceAcquisition::Captured { original } = &original
            && !original.is_saveable()
        {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Ok(Self::SourceAcquisition(original))
    }

    #[cfg(feature = "collector")]
    pub(crate) fn process_cpu(read: Box<CapturedOperationalRead>) -> Result<Self> {
        if !culprit_core::telemetry::cpu_profile_header_is_valid(&read.description) {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        culprit_core::analysis::instance_resources::explain_captured(&read)?;
        Ok(Self::ProcessCpu(read))
    }
    #[cfg(feature = "collector")]
    pub(crate) fn numa_nodes(read: Box<CapturedOperationalRead>) -> Result<Self> {
        if !culprit_core::telemetry::numa_node_header_is_valid(&read.description) {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        culprit_core::analysis::instance_resources::explain_captured(&read)?;
        Ok(Self::NumaNodes(read))
    }

    #[cfg(feature = "collector")]
    pub(crate) fn indexed_views(read: Box<CapturedOperationalRead>) -> Result<Self> {
        culprit_core::analysis::indexed_views::explain_captured(&read)?;
        Ok(Self::IndexedViews(read))
    }
    #[cfg(feature = "collector")]
    pub(crate) fn index_configuration(read: Box<CapturedOperationalRead>) -> Result<Self> {
        culprit_core::analysis::index_configuration::explain_captured(&read)?;
        Ok(Self::IndexConfiguration(read))
    }
    #[cfg(feature = "collector")]
    pub(crate) fn change_capture(
        family: culprit_core::telemetry::MssqlChangeCaptureFamily,
        read: Box<CapturedOperationalRead>,
    ) -> Result<Self> {
        match family {
            culprit_core::telemetry::MssqlChangeCaptureFamily::Cdc => {
                culprit_core::telemetry::cdc_from_capture(&read)?;
            }
            culprit_core::telemetry::MssqlChangeCaptureFamily::ChangeFeed => {
                culprit_core::telemetry::change_feed_from_capture(&read)?;
            }
        }
        Ok(Self::ChangeCapture { family, read })
    }

    #[cfg(all(test, feature = "collector"))]
    pub(crate) fn runtime_fragments(read: Box<culprit_core::telemetry::CapturedQueryHistoryRead>) -> Result<Self> {
        culprit_core::analysis::query_runtime_fragments::explain(&read)?;
        Ok(Self::RuntimeFragments(read))
    }

    #[cfg(all(test, feature = "collector"))]
    pub(crate) fn query_wait_fragments(read: Box<culprit_core::telemetry::CapturedQueryHistoryRead>) -> Result<Self> {
        culprit_core::analysis::query_wait_fragments::explain(&read)?;
        Ok(Self::QueryWaitFragments(read))
    }

    #[cfg(feature = "collector")]
    pub(crate) fn managed_instance_resources(
        read: Box<culprit_core::telemetry::CapturedManagedInstanceResourceRead>,
    ) -> Result<Self> {
        culprit_core::analysis::managed_instance_resources::explain_captured(&read)?;
        Ok(Self::ManagedInstanceResources(read))
    }
    #[cfg(feature = "collector")]
    pub(crate) fn pool_settings(read: Box<culprit_core::telemetry::CapturedPoolSettingsRead>) -> Result<Self> {
        culprit_core::analysis::pool_settings::explain_captured(&read)?;
        Ok(Self::PoolSettings(read))
    }
    pub(crate) fn database_performance_counters(
        read: Box<CapturedOperationalRead>,
        owner: culprit_core::ResolvedEngine,
    ) -> Result<Self> {
        culprit_core::analysis::performance_counters::explain_database_captured(
            &read,
            culprit_core::EngineAccess::admitted(owner),
        )?;
        Ok(Self::DatabasePerformanceCounters(read))
    }

    pub(crate) fn group_replication(read: Box<CapturedOperationalRead>) -> Result<Self> {
        culprit_core::analysis::group_replication::explain_captured(&read)?;
        Ok(Self::GroupReplication(read))
    }

    pub(crate) fn galera(read: Box<CapturedOperationalRead>) -> Result<Self> {
        culprit_core::analysis::galera::explain_captured(&read)?;
        Ok(Self::Galera(read))
    }

    pub(crate) fn table_memory(read: Box<CapturedOperationalRead>) -> Result<Self> {
        culprit_core::telemetry::table_memory_from_capture(&read)?;
        Ok(Self::TableMemory(read))
    }
    pub(crate) fn full_text_populations(read: Box<CapturedOperationalRead>) -> Result<Self> {
        culprit_core::telemetry::full_text_populations_from_capture(&read)?;
        Ok(Self::FullTextPopulations(read))
    }

    pub(crate) fn tempdb_metadata_memory(read: Box<CapturedOperationalRead>) -> Result<Self> {
        culprit_core::analysis::tempdb_metadata_memory::explain_captured(&read)?;
        Ok(Self::TempdbMetadataMemory(read))
    }

    pub(crate) fn memory_clerks(read: Box<CapturedOperationalRead>) -> Result<Self> {
        // The pure view is the one owner of clerk-family admission; keep malformed originals out before scanning.
        culprit_core::analysis::memory_clerks::explain_captured(&read)?;
        Ok(Self::MemoryClerks(read))
    }

    pub(crate) fn hyperscale_log_components(read: Box<CapturedOperationalRead>) -> Result<Self> {
        culprit_core::analysis::hyperscale_log_components::explain_captured(&read)?;
        Ok(Self::HyperscaleLogComponents(read))
    }
    pub(crate) fn attach(self, snapshot: &mut Snapshot) -> Result<()> {
        match self {
            #[cfg(feature = "collector")]
            Self::Multiple(originals) => {
                for original in originals {
                    original.attach(snapshot)?;
                }
            }
            Self::SourceAcquisition(original) => match original {
                culprit_core::RecordedSourceAcquisition::Captured { original } => {
                    snapshot.append_source_acquisition(original)?;
                }
                original @ culprit_core::RecordedSourceAcquisition::Unavailable { .. } => {
                    if snapshot.source_acquisitions().count() >= culprit_core::MAX_RECORDED_SOURCE_ACQUISITIONS {
                        return Err(culprit_core::telemetry::CollectionStop::RowLimit.error());
                    }
                    snapshot.push_source_acquisition(original);
                }
            },
            #[cfg(feature = "collector")]
            Self::ProcessCpu(read) => {
                culprit_core::facts::mssql::append_process_cpu_original(snapshot, read)?;
            }
            #[cfg(feature = "collector")]
            Self::NumaNodes(read) => {
                culprit_core::facts::mssql::append_numa_node(snapshot, read)?;
            }
            #[cfg(feature = "collector")]
            Self::IndexedViews(read) => {
                culprit_core::analysis::indexed_views::explain_captured(&read)?;
                culprit_core::facts::mssql::append_indexed_view_original(snapshot, read)?;
            }
            #[cfg(feature = "collector")]
            Self::IndexConfiguration(read) => {
                culprit_core::analysis::index_configuration::explain_captured(&read)?;
                culprit_core::facts::mssql::append_index_configuration(snapshot, read)?;
            }
            #[cfg(feature = "collector")]
            Self::ChangeCapture { family, read } => {
                culprit_core::facts::mssql::append_change_capture(snapshot, family, read)?;
            }

            #[cfg(all(test, feature = "collector"))]
            Self::RuntimeFragments(read) => {
                culprit_core::analysis::query_runtime_fragments::explain(&read)?;
                let mut slot = culprit_core::facts::mssql::runtime_fragments(snapshot).cloned().map(Box::new);
                retain_history_original(&mut slot, read)?;
                culprit_core::facts::mssql::set_runtime_fragments(snapshot, slot);
            }
            #[cfg(all(test, feature = "collector"))]
            Self::QueryWaitFragments(read) => {
                culprit_core::analysis::query_wait_fragments::explain(&read)?;
                let mut slot = culprit_core::facts::mssql::query_wait_fragments(snapshot).cloned().map(Box::new);
                retain_history_original(&mut slot, read)?;
                culprit_core::facts::mssql::set_query_wait_fragments(snapshot, slot);
            }
            #[cfg(feature = "collector")]
            Self::ManagedInstanceResources(read) => {
                culprit_core::analysis::managed_instance_resources::explain_captured(&read)?;
                if culprit_core::facts::mssql::managed_instance_resources(snapshot).is_some_and(|original|!matches!(original,culprit_core::telemetry::RecordedManagedInstanceResourceRead::Captured {read:previous} if previous.as_ref()==read.as_ref())) {return Err(DeliveryProblem::Conflict.error())}
                culprit_core::facts::mssql::set_managed_instance_resources(
                    snapshot,
                    Some(Box::new(culprit_core::telemetry::RecordedManagedInstanceResourceRead::Captured { read })),
                );
            }
            #[cfg(feature = "collector")]
            Self::PoolSettings(read) => {
                culprit_core::analysis::pool_settings::explain_captured(&read)?;
                if culprit_core::facts::mssql::pool_settings(snapshot).is_some_and(|original| {
                    !matches!(
                        original,
                        culprit_core::telemetry::RecordedPoolSettingsRead::Captured { read: previous }
                            if previous.as_ref() == read.as_ref()
                    )
                }) {
                    return Err(DeliveryProblem::Conflict.error());
                }
                culprit_core::facts::mssql::set_pool_settings(
                    snapshot,
                    Some(Box::new(culprit_core::telemetry::RecordedPoolSettingsRead::Captured { read })),
                );
            }
            #[cfg(feature = "collector")]
            Self::CachedRuntime(read) => {
                if culprit_core::facts::mssql::cached_runtime(snapshot).is_some() {
                    return Err(DeliveryProblem::Conflict.error());
                }
                if !matches!(read.origin, CachedRuntimeReadOrigin::Captured { .. })
                    || !read.is_valid()
                    || !read.matches_native_database(snapshot)
                {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                culprit_core::facts::mssql::set_cached_runtime(snapshot, Some(read));
            }
            Self::HyperscaleLogComponents(read) => {
                if culprit_core::facts::mssql::hyperscale_log_components(snapshot).is_some() {
                    return Err(DeliveryProblem::Conflict.error());
                }
                if !read.is_valid() || !snapshot.matches_captured_database(&read.description.target) {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                culprit_core::facts::mssql::set_hyperscale_log_components(snapshot, Some(read));
            }
            Self::DatabasePerformanceCounters(read) => {
                if culprit_core::facts::mssql::database_performance_counters(snapshot).is_some() {
                    return Err(DeliveryProblem::Conflict.error());
                }
                // The saved connection authorizes attachment, not continuity with the current native member/DB.
                // The original is independently scoped and never enters shared counters or workload grading.
                culprit_core::facts::mssql::set_database_performance_counters(
                    snapshot,
                    Some(culprit_core::telemetry::RecordedPerformanceCounters::Captured { read }),
                );
            }
            Self::GroupReplication(read) => {
                // Exact saved connection authorizes this historical attachment; no current route/member join.
                culprit_core::facts::mysql::append_group_replication(snapshot, read)?;
            }
            Self::Galera(read) => {
                // Exact saved connection authorizes this historical attachment; no current route/member join.
                culprit_core::facts::mysql::append_galera(snapshot, read)?;
            }
            Self::TableMemory(read) => {
                // Saved-connection admission does not establish a match to current scan tables or native members.
                culprit_core::facts::mssql::append_table_memory(snapshot, read)?;
            }
            Self::FullTextPopulations(read) => {
                // Saved-connection admission does not establish a match to current scan tables or native members.
                culprit_core::facts::mssql::append_full_text_population(snapshot, read)?;
            }
            Self::TempdbMetadataMemory(read) => {
                if culprit_core::facts::mssql::tempdb_metadata_memory(snapshot).is_some() {
                    return Err(DeliveryProblem::Conflict.error());
                }
                // Keep the authenticated shared native owner, including an unknown current scan identity.
                culprit_core::facts::mssql::set_tempdb_metadata_memory(snapshot, Some(read));
            }
            Self::MemoryClerks(read) => {
                if culprit_core::facts::mssql::memory_clerks(snapshot).is_some()
                    || snapshot.pressure.as_ref().is_some_and(|pressure| {
                        pressure
                            .native
                            .resource_counters
                            .as_deref()
                            .is_some_and(|sets| sets.iter().any(memory_clerk_candidate))
                    })
                {
                    return Err(DeliveryProblem::Conflict.error());
                }
                // The original SharedInstance describes historical server allocations. A current database scan
                // supplies no matching member proof and cannot turn this into database-local/current evidence.
                culprit_core::facts::mssql::set_memory_clerks(snapshot, Some(read));
            }
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "collector"))]
mod query_wait_tests;

#[cfg(all(test, feature = "collector"))]
mod change_capture_tests;
#[cfg(all(test, feature = "collector"))]
fn retain_history_original(
    slot: &mut Option<Box<culprit_core::telemetry::RecordedQueryHistoryRead>>,
    read: Box<culprit_core::telemetry::CapturedQueryHistoryRead>,
) -> Result<()> {
    use culprit_core::telemetry::RecordedQueryHistoryRead;
    if !read.is_valid() {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    if slot.as_deref().is_some_and(|original|!matches!(original,RecordedQueryHistoryRead::Captured {read:before} if before.as_ref()==read.as_ref())) {return Err(DeliveryProblem::Conflict.error())}
    *slot = Some(Box::new(RecordedQueryHistoryRead::Captured { read }));
    Ok(())
}

#[cfg(all(test, feature = "collector"))]
mod numa_node_tests;

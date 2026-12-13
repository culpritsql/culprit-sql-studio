//! Settled native originals from the common scan shared by every selected Query Store population.
#[cfg(feature = "plan-codecs")]
pub mod acquisition;
#[cfg(feature = "plan-codecs")]
pub mod areas;
pub mod catalog;
pub mod coverage;
#[cfg(feature = "plan-codecs")]
mod populations;
pub mod resources;
#[cfg(feature = "plan-codecs")]
mod server;
#[cfg(feature = "plan-codecs")]
pub mod signals;

#[cfg(all(feature = "plan-codecs", feature = "native-test-support"))]
pub mod fixtures {
    pub use super::populations::{WorkloadPart, acquire, collect_workload, failed_part};
}
#[cfg(feature = "plan-codecs")]
fn target(sessions: &impl ScanSessions, probe: &crate::probe::Probe) -> culprit_protocol::CollectionTarget {
    let (host, port) = sessions.endpoint();
    culprit_model::DatabaseIdentity::server(crate::ID, &probe.database, host, port, None).into()
}

mod sessions;
pub use sessions::{ScanSessions, application_budget, query_store_budget};

use crate::{
    catalog::{database_properties::DatabasePropertiesRead, indexes::MssqlIndexedViewCatalog, projection::CatalogRows},
    memory_failures::MemoryFailureSnapshot,
    native_failures::extended_events::MssqlExtendedEventsSnapshot,
    operations::storage::OperationalScan,
    plan_cache::PlanCacheUse,
    workload_advice::TuningAdvice,
};

/// Index-usage counter population for a SQL Server scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanIndexUsageScope {
    /// `sys.dm_db_index_usage_stats` records usage only for the connected member.
    ConnectedMember,
}

impl MssqlScanOriginals {
    pub fn index_usage_scope(&self) -> ScanIndexUsageScope {
        ScanIndexUsageScope::ConnectedMember
    }
}

pub struct MssqlScanOriginals {
    pub cleanup: crate::cleanup::capture::ScanCleanup,
    pub catalog: CatalogRows,
    pub indexed_views: Option<Box<MssqlIndexedViewCatalog>>,
    pub database_properties: Option<Box<DatabasePropertiesRead>>,
    pub resources: Vec<crate::resources::database_history::Sample>,
    pub posture: Option<crate::catalog::database_properties::DatabasePosture>,
    pub storage: OperationalScan,
    pub page_waits: Option<crate::request_work::page_waits::NativePageWaitSnapshot>,
    pub jobs: Option<crate::agent_jobs::capture::AgentInventory>,
    pub compiler_gateways: Option<Vec<crate::request_work::compiler::GatewaySample>>,
    pub compilation: Option<crate::query_store::compilation::capture::CompilationRead>,
    pub task_space: Option<crate::request_work::task_space::NativeTaskSpaceSnapshot>,
    pub memory_failures: Option<MemoryFailureSnapshot>,
    pub extended_events: Option<MssqlExtendedEventsSnapshot>,
    pub pressure: Option<crate::resources::scan_pressure::PressureReadings>,
    pub plan_cache: Option<PlanCacheUse>,
    pub tuning: Option<TuningAdvice>,
}

use crate::scan_workload::Workload;
use culprit_model::{
    Coverage, Environment, LocalizedText, MissingCapability, NativeIdentity, Result, ServerInfo, SnapshotBaseFields,
    SourceOutcome, SourceState, UtcInstant, WorkloadKind, snapshot_options::SnapshotOptions, waits::WaitStat,
    workload::RuntimePopulationCatalog,
};
use culprit_protocol::CollectionStop;

/// Includes the full shared snapshot in the requested report and every retained population.
pub const MAX_POPULATION_SNAPSHOT_BYTES: usize = 128 * 1024 * 1024;

pub struct MssqlAcquisition {
    pub base: SnapshotBaseFields,
    pub originals: MssqlScanOriginals,
    pub followup_coverage: Vec<Coverage>,
    pub workloads: PopulationWorkloads,
}

pub struct PopulationWorkloads {
    pub requested: WorkloadRead,
    pub populations: Vec<(NativeIdentity, WorkloadRead)>,
    pub catalog: Option<RuntimePopulationCatalog>,
}

pub struct WorkloadRead {
    pub workload: Option<Workload>,
    pub waits: Vec<WaitStat>,
    pub coverage: Coverage,
}

impl WorkloadRead {
    /// Connected-member wait totals cannot stand in for a selected Query Store group's missing or empty waits.
    pub fn replaces_shared_waits(&self, options: &SnapshotOptions) -> bool {
        self.workload.as_ref().is_some_and(|workload| workload.kind == Some(WorkloadKind::IntervalHistory))
            || options.workload_population.is_some()
            || !self.waits.is_empty()
    }
}

/// Build an honest unavailable population stub when the total population byte budget cannot keep a full shared copy.
pub fn limited_population_fields(shared: &SnapshotBaseFields) -> SnapshotBaseFields {
    let reason = CollectionStop::ByteLimit.error().message_source();
    let mut server = shared.server.clone();
    for capability in std::mem::take(&mut server.capabilities) {
        server.missing.retain(|missing| missing.capability != capability);
        server.missing.push(MissingCapability::new(capability, reason.clone()));
    }
    let mut fields = database_fields(
        shared.id.clone(),
        shared.connection.clone(),
        shared.environment,
        shared.taken_at.clone(),
        shared.duration_ms,
        server,
    );
    fields.identity = shared.identity.clone();
    fields.runtime_populations = shared.runtime_populations.clone();
    fields.sources = shared
        .sources
        .iter()
        .map(|source| SourceOutcome {
            source: source.source.clone(),
            state: SourceState::Unavailable,
            reason: Some(LocalizedText::new(reason.clone())),
        })
        .collect();
    let mut coverage = Coverage::default();
    coverage.source_failed(&crate::query_store::QUERY_STORE, &CollectionStop::ByteLimit.error());
    coverage.apply_to(&mut fields.server, &mut fields.notes, &mut fields.sources);
    fields
}

/// Retain full per-population snapshots only while the shared population budget still preserves one honest stub
/// for every selector and the requested report itself.
pub fn retain_populations<S: serde::Serialize>(
    populations: Vec<(NativeIdentity, WorkloadRead)>,
    requested_workload: &Option<Workload>,
    options: &SnapshotOptions,
    common_bytes: usize,
    limit: usize,
    mut build_limited: impl FnMut(&SnapshotOptions) -> Result<S>,
    mut build_full: impl FnMut(WorkloadRead, &SnapshotOptions) -> Result<S>,
) -> Result<Vec<S>> {
    let mut remaining = limit;
    let mut retained = Vec::with_capacity(populations.len());
    // Reserve an honest unavailable result for every selector before retaining any full shared-payload copy.
    let unavailable = populations
        .iter()
        .map(|(selector, _)| {
            let selected = SnapshotOptions { workload_population: Some(selector.clone()), ..options.clone() };
            let snapshot = build_limited(&selected)?;
            let bytes = serialized_size(&snapshot, remaining)?;
            remaining = remaining.checked_sub(bytes).ok_or_else(|| CollectionStop::ByteLimit.error())?;
            Ok((snapshot, selected, bytes))
        })
        .collect::<Result<Vec<_>>>()?;
    let requested_workload_bytes = serialized_size(requested_workload, remaining)?;
    remaining = common_bytes
        .checked_add(requested_workload_bytes)
        .and_then(|used| remaining.checked_sub(used))
        .ok_or_else(|| CollectionStop::ByteLimit.error())?;

    for ((_, part), (limited, selected, reserved)) in populations.into_iter().zip(unavailable) {
        let workload_bytes = serialized_size(&part.workload, limit)?;
        let full_bytes = common_bytes.saturating_add(workload_bytes);
        let additional = full_bytes.saturating_sub(reserved);
        if additional <= remaining {
            remaining -= additional;
            retained.push(build_full(part, &selected)?);
        } else {
            // The selector remains available for a later explicit request without borrowing healthy-empty facts.
            retained.push(limited);
        }
    }
    Ok(retained)
}

pub fn serialized_size(value: &impl serde::Serialize, limit: usize) -> Result<usize> {
    use culprit_model::serialization::{JsonSizeError, json_size};
    json_size(value, limit).map_err(|error| match error {
        JsonSizeError::LimitExceeded => CollectionStop::ByteLimit.error(),
        JsonSizeError::Serialization => crate::row::invalid_data(),
    })
}
pub fn database_fields(
    id: String,
    connection: String,
    environment: Environment,
    taken_at: UtcInstant,
    duration_ms: f64,
    server: ServerInfo,
) -> SnapshotBaseFields {
    SnapshotBaseFields {
        id,
        connection,
        environment,
        taken_at,
        duration_ms,
        server,
        identity: None,
        runtime_populations: None,
        workload: None,
        query_families: Vec::new(),
        tables: Vec::new(),
        indexes: Vec::new(),
        columns: Vec::new(),
        foreign_keys: Vec::new(),
        missing_indexes: Vec::new(),
        statistics: Vec::new(),
        constraints: Vec::new(),
        histograms: None,
        settings: Vec::new(),
        waits: Vec::new(),
        resources: Vec::new(),
        pressure: None,
        deadlocks: None,
        evictions_before: None,
        sizes_before: None,
        scan_request: None,
        notes: Vec::new(),
        sources: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{Capability, SourceId, waits::WaitStat};

    pub(super) fn workload_with(kind: Option<WorkloadKind>) -> Workload {
        Workload {
            population: None,
            population_catalog: None,
            source: "Query Store".into(),
            kind,
            windowed: kind == Some(WorkloadKind::IntervalHistory),
            log: None,
            window_start: None,
            window_end: None,
            window_hours: None,
            total_time_ms: 10.0,
            total_cpu_ms: None,
            total_executions: 2.0,
            query_count: 1.0,
            queries: Vec::new(),
            timeline: None,
            untracked_time_ms: None,
            hourly_time_ms: None,
            min_logged_ms: None,
            history_inputs: Vec::new(),
            counter_set: None,
            eviction_rounds: None,
            source_label: None,
        }
    }

    fn base_fields() -> SnapshotBaseFields {
        let mut server = ServerInfo {
            engine: crate::ID,
            product: String::new(),
            version: "16.0".into(),
            edition: Some("Developer Edition".into()),
            cloud: None,
            platform: None,
            database: "shop".into(),
            database_size_bytes: None,
            started_at: None,
            read_only_session: true,
            capabilities: vec![Capability::IntervalHistory, Capability::TableStats],
            missing: vec![MissingCapability::new(Capability::TableStats, culprit_model::message!("old reason"))],
        };
        server
            .missing
            .push(MissingCapability::new(Capability::EstimatedPlans, culprit_model::message!("permission denied")));
        let mut fields = database_fields(
            "scan-1".into(),
            "demo".into(),
            Environment::Development,
            UtcInstant::parse("2026-01-01T00:00:00Z").unwrap(),
            12.0,
            server,
        );
        fields.sources = vec![SourceOutcome {
            source: SourceId::parse("sys.tables").unwrap(),
            state: SourceState::Collected,
            reason: None,
        }];
        fields
    }

    #[test]
    fn query_store_and_selected_populations_replace_shared_waits_while_plan_cache_keeps_them() {
        let default_options = SnapshotOptions::default();
        let selected_options =
            SnapshotOptions { workload_population: Some(NativeIdentity::new("7")), ..SnapshotOptions::default() };

        let query_store = WorkloadRead {
            workload: Some(workload_with(Some(WorkloadKind::IntervalHistory))),
            waits: Vec::new(),
            coverage: Coverage::default(),
        };
        assert!(query_store.replaces_shared_waits(&default_options));

        let empty_selected = WorkloadRead { workload: None, waits: Vec::new(), coverage: Coverage::default() };
        assert!(empty_selected.replaces_shared_waits(&selected_options));
        assert!(!empty_selected.replaces_shared_waits(&default_options));

        let plan_cache_without_waits = WorkloadRead {
            workload: Some(workload_with(Some(WorkloadKind::PlanCache))),
            waits: Vec::new(),
            coverage: Coverage::default(),
        };
        assert!(!plan_cache_without_waits.replaces_shared_waits(&default_options));

        let plan_cache_with_waits = WorkloadRead {
            workload: Some(workload_with(Some(WorkloadKind::PlanCache))),
            waits: vec![WaitStat {
                category: None,
                wait_type: Some("CXPACKET".into()),
                wait_ms: Some(42.0),
                tasks: Some(1.0),
                mechanism: None,
            }],
            coverage: Coverage::default(),
        };
        assert!(plan_cache_with_waits.replaces_shared_waits(&default_options));
    }

    #[test]
    fn limited_population_fields_strip_capabilities_and_mark_sources_unavailable_with_byte_limit() {
        let shared = base_fields();
        let limited = limited_population_fields(&shared);
        assert!(limited.server.capabilities.is_empty());
        assert!(limited.tables.is_empty());
        assert_eq!(limited.id, shared.id);
        assert_eq!(limited.identity, shared.identity);
        assert_eq!(limited.runtime_populations, shared.runtime_populations);
        assert_eq!(
            limited.server.missing.iter().filter(|entry| entry.capability == Capability::TableStats).count(),
            1,
            "moved capabilities deduplicate any prior missing entry"
        );
        assert!(limited.server.missing.iter().any(|entry| entry.capability == Capability::IntervalHistory));
        assert!(limited.server.missing.iter().any(|entry| entry.capability == Capability::EstimatedPlans));
        assert!(limited.sources.iter().all(|source| source.state == SourceState::Unavailable));
        assert!(limited.sources.iter().any(|source| source.source == crate::query_store::QUERY_STORE.name));
    }

    #[test]
    fn retain_populations_reserves_stubs_before_keeping_full_copies_and_rejects_oversized_requests() {
        #[derive(Debug, PartialEq, Eq, serde::Serialize)]
        struct Entry {
            selector: String,
            full: bool,
        }

        let options = SnapshotOptions::default();
        let populations = || {
            vec![
                (
                    NativeIdentity::new("1"),
                    WorkloadRead { workload: None, waits: Vec::new(), coverage: Coverage::default() },
                ),
                (
                    NativeIdentity::new("2"),
                    WorkloadRead { workload: None, waits: Vec::new(), coverage: Coverage::default() },
                ),
            ]
        };
        let stub = Entry { selector: "1".into(), full: false };
        let stub_bytes = serialized_size(&stub, 1024).unwrap();
        let requested_null_bytes = serialized_size(&Option::<Workload>::None, 1024).unwrap();
        let common_bytes = stub_bytes + 40;
        let full_additional = (common_bytes + requested_null_bytes) - stub_bytes;
        // Budget covers both stubs + common + requested + exactly one full upgrade.
        let limit = stub_bytes * 2 + common_bytes + requested_null_bytes + full_additional;

        let kept = retain_populations(
            populations(),
            &None,
            &options,
            common_bytes,
            limit,
            |selected| Ok(Entry { selector: selected.workload_population.as_ref().unwrap().id.clone(), full: false }),
            |_, selected| Ok(Entry { selector: selected.workload_population.as_ref().unwrap().id.clone(), full: true }),
        )
        .unwrap();
        assert_eq!(kept, vec![Entry { selector: "1".into(), full: true }, Entry { selector: "2".into(), full: false }]);

        let too_small = stub_bytes * 2 + common_bytes + requested_null_bytes - 1;
        let err = retain_populations(
            populations(),
            &None,
            &options,
            common_bytes,
            too_small,
            |selected| Ok(Entry { selector: selected.workload_population.as_ref().unwrap().id.clone(), full: false }),
            |_, selected| Ok(Entry { selector: selected.workload_population.as_ref().unwrap().id.clone(), full: true }),
        )
        .unwrap_err();
        assert_eq!(CollectionStop::from_error(&err), CollectionStop::ByteLimit);
    }

    #[test]
    fn scan_originals_declares_connected_member_index_usage_scope() {
        let originals = MssqlScanOriginals {
            cleanup: Default::default(),
            catalog: Default::default(),
            indexed_views: None,
            database_properties: None,
            resources: Vec::new(),
            posture: None,
            storage: OperationalScan {
                target: culprit_model::DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into(),
                context: Err(CollectionStop::SourceUnavailable.error()),
                read_complete: true,
                reads: Vec::new(),
                suspect_pages: None,
                coverage: Coverage::default(),
            },
            page_waits: None,
            jobs: None,
            compiler_gateways: None,
            compilation: None,
            task_space: None,
            memory_failures: None,
            extended_events: None,
            pressure: None,
            plan_cache: None,
            tuning: None,
        };
        assert_eq!(originals.index_usage_scope(), ScanIndexUsageScope::ConnectedMember);
    }
}

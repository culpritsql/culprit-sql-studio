//! Attach the SQL Server scan's families in stable observation order at native composition.
use super::{MssqlFact, bind_operational_scan};
use crate::telemetry::NativeDataset;
use crate::{
    Observation, ObservationBody, ResourceSample, SnapshotNative,
    operations::IndexUsageScope,
    source_id,
    telemetry::{CompilationSnapshot, CompilerAdmissionSnapshot},
};
use culprit_model::posture::PostureSnapshot;
use culprit_model::{Coverage, MeasurementScope, SnapshotBaseFields};
use culprit_mssql::scan::{MssqlScanOriginals, ScanIndexUsageScope};
use culprit_mssql::{
    agent_jobs::JOBS as MSSQL_AGENT_JOBS_SOURCE, catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
};

pub fn bind_database_property(
    point: culprit_mssql::catalog::database_properties::DatabasePropertiesObservation,
) -> culprit_model::error::Result<Observation> {
    Ok(Observation::sample(
        DATABASE_PROPERTIES_SOURCE,
        point.key()?,
        ObservationBody::Engine(MssqlFact::DatabaseProperties(Box::new(point)).into()),
    ))
}

impl From<culprit_mssql::query_store::compilation::capture::CompilationRead> for CompilationSnapshot {
    fn from(read: culprit_mssql::query_store::compilation::capture::CompilationRead) -> Self {
        Self {
            source: source_id::QUERY_COMPILATION.into(),
            context: read.context,
            observed_from: read.observed_from,
            observed_until: read.observed_until,
            observations: read.observations.into_iter().map(super::bind_keyed_compilation).collect(),
        }
    }
}

pub fn database_resource_measurement(
    sample: &culprit_mssql::resources::database_history::Sample,
) -> crate::telemetry::ResourceMeasurement {
    super::resource_history::wrap_resource_measurement(sample.measurement_fields())
}

pub fn bind_execution_grant(
    grant: culprit_mssql::request_work::memory::NativeExecutionGrant,
) -> crate::telemetry::ExecutionGrantObservation {
    grant.map_request(super::bind_activity_point)
}

fn bind_request_memory(
    read: culprit_mssql::request_work::memory::NativeRequestMemory,
) -> crate::telemetry::RequestMemorySnapshot {
    crate::telemetry::RequestMemorySnapshot {
        context: read.context,
        source: read.source,
        observed_at: read.observed_at,
        observations: read.observations.into_iter().map(bind_execution_grant).collect(),
    }
}

pub fn bind_statement_grants(
    read: culprit_mssql::plan_cache::grants::StatementGrantRead,
) -> crate::telemetry::StatementGrantSnapshot {
    use crate::telemetry::{
        CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, StatementGrantSnapshot,
    };
    use culprit_mssql_portable::capture::MssqlDataset;
    let context = read.context;
    StatementGrantSnapshot {
        capture: read.capture,
        description: CollectionDescription {
            target: context.target,
            partition: context.partition,
            source: read.coverage.source.clone(),
            continuity: culprit_model::SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::StatementGrants)),
                observed_from: context.observed_from,
                observed_until: context.observed_until,
                records: read.coverage.records,
                sources: vec![read.coverage],
            }),
        },
        observations: read.observations,
    }
}

pub fn bind_pressure(readings: culprit_mssql::resources::scan_pressure::PressureReadings) -> crate::Pressure {
    crate::Pressure {
        base: readings.base,
        native: crate::waits::PressureNative {
            instance_resources: readings.instance_resources,
            configured_log_rates: readings.configured_log_rates,
            resource_counters: readings.resource_counters,
            wait_counters: readings.wait_counters.map(|read| Box::new(bind_wait_counters(read))),
            grants: readings.grants.into_iter().map(bind_statement_grants).collect(),
            request_memory: readings.request_memory.map(bind_request_memory),
            replication: readings.replication.map(|read| {
                Box::new(crate::telemetry::ReplicationSnapshot {
                    context: read.context.into(),
                    sources: read.sources,
                    observations: read.observations.into_iter().map(Into::into).collect(),
                })
            }),
            ..Default::default()
        },
    }
}

pub fn bind_performance_counters(
    read: culprit_mssql::resources::performance::PerformanceRead,
) -> culprit_model::error::Result<Vec<crate::Observation>> {
    read.into_counter_sets()
        .map(|sample| crate::Observation::from_counters(crate::source_id::PERFORMANCE_COUNTERS, sample))
        .collect()
}

pub fn bind_wait_counters(
    read: culprit_mssql::resources::scan_pressure::WaitCounterRead,
) -> crate::telemetry::WaitCounterSnapshot {
    crate::telemetry::WaitCounterSnapshot {
        pool_current: None,
        context: read.context,
        sources: vec![read.coverage],
        observations: read.observations.into_iter().map(Into::into).collect(),
        read_complete: true,
    }
}

impl SnapshotNative {
    pub fn bind_mssql_scan(&mut self, base: &mut SnapshotBaseFields, originals: MssqlScanOriginals) -> Coverage {
        let index_usage_scope = match originals.index_usage_scope() {
            ScanIndexUsageScope::ConnectedMember => IndexUsageScope::ConnectedMember,
        };
        if let Some(read) = originals.indexed_views {
            self.record_mssql(
                culprit_model::coverage::sources::INDEXES,
                MeasurementScope::Database,
                MssqlFact::IndexedViews(read),
            );
        }
        self.observations.push(Observation::database(
            culprit_model::coverage::sources::INDEXES,
            ObservationBody::IndexUsageScope(index_usage_scope),
        ));
        let cleanup = originals.cleanup;
        for read in cleanup
            .persistent_versions
            .map(|sample| super::cleanup_capture::bind_sample(sample, super::bind_persistent_versions))
            .into_iter()
            .chain(
                cleanup
                    .transactions
                    .map(|sample| super::cleanup_capture::bind_sample(sample, super::bind_cleanup_horizon)),
            )
        {
            self.record_mssql(read.source.clone(), MeasurementScope::Database, MssqlFact::Cleanup(Box::new(read)));
        }
        if let Some(samples) = originals.compiler_gateways {
            let read = CompilerAdmissionSnapshot {
                source: source_id::COMPILATION_GATEWAYS.into(),
                context: None,
                observations: samples.into_iter().map(bind_compiler_gateway).collect(),
            };
            self.record_mssql(
                source_id::COMPILATION_GATEWAYS,
                MeasurementScope::Server,
                MssqlFact::CompilerAdmission(Box::new(read)),
            );
        }
        if let Some(read) = originals.database_properties {
            self.record_mssql(
                DATABASE_PROPERTIES_SOURCE,
                MeasurementScope::Database,
                MssqlFact::DatabasePropertiesRead(read),
            );
        }
        if let Some(read) = originals.compilation {
            self.record_mssql(
                source_id::QUERY_COMPILATION,
                MeasurementScope::Database,
                MssqlFact::QueryCompilation(Box::new(read.into())),
            );
        }
        if let Some(read) = originals.posture {
            let posture = PostureSnapshot {
                unencrypted_sessions: read.unencrypted_sessions,
                last_integrity_check_days: read.last_integrity_check_days,
                ..Default::default()
            };
            self.observations.push(Observation::database(
                culprit_model::posture::POSTURE_SOURCE,
                ObservationBody::Posture(Box::new(posture)),
            ));
        }
        self.record_mssql_catalog(base, originals.catalog);
        base.resources = self.record_resources(
            originals
                .resources
                .iter()
                .map(|sample| ResourceSample::from_measurement(database_resource_measurement(sample)))
                .collect(),
        );
        if let Some(readings) = originals.pressure {
            let pressure = bind_pressure(readings);
            base.pressure = Some(pressure.base);
            self.pressure = Some(pressure.native);
        }
        self.plan_cache = originals.plan_cache;
        self.tuning = originals.tuning;
        let storage = bind_operational_scan(&base.server.database, originals.storage);
        self.observations.extend(storage.observations);
        self.suspect_pages = storage.suspect_pages;
        if let Some(read) = originals.memory_failures {
            self.record_mssql(read.source.clone(), read.scope, MssqlFact::MemoryFailures(Box::new(read)));
        }
        if let Some(read) = originals.page_waits {
            let read = super::bind_page_wait_snapshot(read);
            self.record_mssql(
                source_id::PAGE_WAIT_TARGETS,
                MeasurementScope::Database,
                MssqlFact::PageWaits(Box::new(read)),
            );
        }
        if let Some(read) = originals.task_space {
            let read = super::bind_task_space_snapshot(read);
            self.record_mssql(
                source_id::TASK_SPACE,
                MeasurementScope::Server,
                MssqlFact::TaskSpaceRead(Box::new(read)),
            );
        }
        if let Some(read) = originals.jobs {
            let snapshot = super::bind_agent_inventory(read);
            self.record_mssql(
                MSSQL_AGENT_JOBS_SOURCE,
                MeasurementScope::Server,
                MssqlFact::AgentJobs { snapshot: Box::new(snapshot), read_complete: true },
            );
        }
        if let Some(read) = originals.extended_events {
            self.record_mssql(read.source.clone(), MeasurementScope::Server, MssqlFact::ExtendedEvents(Box::new(read)));
        }
        storage.coverage
    }

    fn record_mssql(&mut self, source: impl Into<String>, scope: MeasurementScope, fact: MssqlFact) {
        self.observations.push(Observation::new(source.into(), scope, ObservationBody::Engine(fact.into())));
    }
}

pub fn bind_compiler_gateway(sample: culprit_mssql::request_work::compiler::GatewaySample) -> Observation {
    let (key, counters) = sample.into_parts();
    Observation::sample(source_id::COMPILATION_GATEWAYS, key, ObservationBody::CounterSet(Box::new(counters)))
}

#[cfg(test)]
mod tests {

    use super::{bind_statement_grants, bind_wait_counters};
    use crate::source_id;
    use culprit_model::{
        CaptureIdentity, DatabaseIdentity, MeasurementScope, NativeIdentity, ResetMarker, SharedResourceIdentity,
        SharedResourceKind, SourceState, plan::DefinitionPayload, workload::StatementOrigin,
    };
    use culprit_mssql::plan_cache::{
        grants::{StatementGrantRead, StatementGrantStatistics},
        runtime::{CachedStatementContext, CachedStatementIdentity},
    };
    use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

    fn grant_context(from: &str, until: &str, qualified_member: bool) -> NativeReadContext {
        NativeReadContext {
            target: CollectionTarget::Database(DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MSSQL,
                "shop",
                "fixture.invalid",
                1433,
                None,
            )),
            partition: SourcePartition::InstanceLocal {
                member: qualified_member.then(|| SharedResourceIdentity {
                    engine: culprit_portable_roster::engine_ids::MSSQL,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("fixture-instance"),
                    native: NativeIdentity::new("node-1"),
                }),
                epoch: Some("100".into()),
            },
            observed_from: from.into(),
            observed_until: until.into(),
            database_writable: Some(true),
        }
    }

    fn grant_entry(
        generation: &str,
        total_grant_kb: &str,
        grammar: &culprit_model::dialect::grammar::GrammarProfile,
    ) -> StatementGrantStatistics {
        StatementGrantStatistics {
            context: CachedStatementContext {
                identity: CachedStatementIdentity {
                    plan_handle: format!("0x{}", "01".repeat(44)),
                    sql_handle: format!("0x{}", "02".repeat(20)),
                    statement_start_bytes: 0,
                    statement_end_bytes: -1,
                    created_without_offset: "2020-01-01T10:00:00.0030000".into(),
                    plan_generation: generation.into(),
                },
                database_id: 7,
                query_hash: Some("0x0123456789ABCDEF".into()),
                origin: StatementOrigin::Application,
                monitoring_template_id: None,
                source_text_bytes: Some("16".into()),
                source_text_complete: true,
            },
            statement: DefinitionPayload::sql_with_grammar("SELECT 1", grammar),
            available_columns: vec!["total_grant_kb".into(), "total_used_grant_kb".into()],
            executions: Some("2".into()),
            last_execution_without_offset: Some("2020-01-01T10:01:00.0070000".into()),
            total_grant_kibibytes: Some(total_grant_kb.into()),
            total_used_kibibytes: Some("10".into()),
            last_grant_kibibytes: Some("12".into()),
            last_used_kibibytes: Some("8".into()),
            min_grant_kibibytes: Some("8".into()),
            min_used_kibibytes: Some("4".into()),
            max_grant_kibibytes: Some("12".into()),
            max_used_kibibytes: Some("8".into()),
            reset: ResetMarker::Unknown,
        }
    }

    #[test]
    fn bind_statement_grants_preserves_incarnations_partial_coverage_and_distinct_captures() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let grammar = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
        let read = StatementGrantRead::from_selected(
            CaptureIdentity { observation_id: "grants-capture-1".into(), revision: None },
            grant_context("2020-01-01T06:02:00Z", "2020-01-01T06:02:01Z", true),
            Some(vec![grant_entry("1", "20", grammar), grant_entry("2", "9007199254740993", grammar)]),
        )
        .unwrap();
        let snapshot = bind_statement_grants(read);
        assert!(snapshot.is_valid());
        assert!(snapshot.description.partition.is_qualified());
        assert_eq!(snapshot.observations.len(), 2);
        assert_ne!(
            snapshot.observations[0].context.identity.key().unwrap(),
            snapshot.observations[1].context.identity.key().unwrap()
        );
        assert_eq!(snapshot.observations[0].total_grant_kibibytes.as_deref(), Some("20"));
        assert_eq!(snapshot.observations[1].total_grant_kibibytes.as_deref(), Some("9007199254740993"));
        let coverage = &snapshot.description.observation.snapshot().unwrap().sources[0];
        assert_eq!(coverage.state, SourceState::Partial);
        assert!(!coverage.complete_scope);

        // Equal native clocks with distinct capture identities remain distinct snapshots.
        let first = bind_statement_grants(
            StatementGrantRead::from_selected(
                CaptureIdentity { observation_id: "grants-equal-1".into(), revision: None },
                grant_context("2020-01-01T06:02:00Z", "2020-01-01T06:02:00Z", true),
                Some(vec![grant_entry("1", "20", grammar)]),
            )
            .unwrap(),
        );
        let second = bind_statement_grants(
            StatementGrantRead::from_selected(
                CaptureIdentity { observation_id: "grants-equal-2".into(), revision: None },
                grant_context("2020-01-01T06:02:00Z", "2020-01-01T06:02:00Z", true),
                Some(vec![grant_entry("1", "20", grammar)]),
            )
            .unwrap(),
        );
        assert_eq!(first.description, second.description);
        assert_eq!(first.observations, second.observations);
        assert_ne!(first.capture, second.capture);
        assert_ne!(first.key().unwrap(), second.key().unwrap());

        // Empty selected grant entries stay partial, never claiming an empty cache.
        let empty = bind_statement_grants(
            StatementGrantRead::from_selected(
                CaptureIdentity { observation_id: "grants-empty".into(), revision: None },
                grant_context("2020-01-01T06:02:00Z", "2020-01-01T06:02:01Z", true),
                Some(Vec::new()),
            )
            .unwrap(),
        );
        assert!(empty.is_valid());
        assert!(empty.observations.is_empty());
        let empty_coverage = &empty.description.observation.snapshot().unwrap().sources[0];
        assert_eq!(empty_coverage.state, SourceState::Partial);
        assert_eq!(empty_coverage.records, 0);
        assert!(!empty_coverage.complete_scope);

        // Missing member keeps a partial unqualified point.
        let unqualified = bind_statement_grants(
            StatementGrantRead::from_selected(
                CaptureIdentity { observation_id: "grants-unqualified".into(), revision: None },
                grant_context("2020-01-01T06:02:00Z", "2020-01-01T06:02:00Z", false),
                Some(vec![grant_entry("1", "20", grammar)]),
            )
            .unwrap(),
        );
        assert!(!unqualified.description.partition.is_qualified());
        assert_eq!(unqualified.observations.len(), 1);
        assert_eq!(unqualified.observations[0].total_grant_kibibytes.as_deref(), Some("20"));
        assert_eq!(unqualified.description.observation.snapshot().unwrap().sources[0].state, SourceState::Partial);
    }

    #[test]
    fn bind_wait_counters_preserves_scope_unknown_reset_and_inconsistent_wait_totals() {
        use culprit_model::{Counter, StateSourceCoverage};
        use culprit_mssql::{activity::WaitSample, resources::scan_pressure::WaitCounterRead};
        use culprit_protocol::{CollectionStop, ObservationReadContext};

        let sample = |name: &str, scope, tasks: u64, wait_ms: u64, signal_ms: u64| WaitSample {
            name: name.into(),
            scope,
            waiting_tasks_count: Counter::new(tasks),
            wait_time_ms: Counter::new(wait_ms),
            signal_wait_time_ms: Counter::new(signal_ms),
            max_wait_time_ms: Counter::new(wait_ms),
        };
        let collector_context = ObservationReadContext::Collector {
            observed_from: "2020-01-01T06:00:00Z".into(),
            observed_until: "2020-01-01T06:00:01Z".into(),
        };
        for scope in [MeasurementScope::Server, MeasurementScope::Database] {
            let read = WaitCounterRead {
                context: Some(collector_context.clone()),
                coverage: StateSourceCoverage::collected(source_id::WAITS.into(), 4),
                observations: vec![
                    sample("WRITELOG", scope, 9_007_199_254_740_993, 9_007_199_254_740_993, 2),
                    sample("LOGBUFFER", scope, 1, 3, 1),
                    sample("SLEEP_TASK", scope, 1, 2, 0),
                    sample("BACKGROUND_NATIVE_WAIT", scope, 1, 1, 0),
                ],
            };
            let bound = bind_wait_counters(read);
            assert!(bound.is_valid_for(culprit_portable_roster::engine_ids::MSSQL));
            assert_eq!(bound.context.as_ref(), Some(&collector_context));
            assert!(bound.read_complete);
            assert_eq!(bound.sources[0].records, 4);
            assert_eq!(bound.observations.len(), 4);
            assert_eq!(bound.observations[0].wait_time_ms, "9007199254740993");
            assert_eq!(bound.observations[0].waiting_tasks_count, "9007199254740993");
            assert!(bound.observations.iter().all(|row| row.scope == scope && row.reset == ResetMarker::Unknown));
            assert!(bound.observations.iter().any(|row| row.wait_type == "LOGBUFFER"));
        }

        // Empty and unconfirmed-shutdown coverages retain valid snapshot state without fabricating waits.
        for (coverage, expected_stop) in [
            (StateSourceCoverage::collected(source_id::WAITS.into(), 0), None),
            (
                StateSourceCoverage::unavailable(
                    source_id::WAITS.into(),
                    culprit_model::ErrorCode::Timeout,
                    Some(CollectionStop::CancellationUnconfirmed),
                ),
                Some(CollectionStop::CancellationUnconfirmed),
            ),
        ] {
            let expected_state = coverage.state;
            let bound = bind_wait_counters(WaitCounterRead { context: None, coverage, observations: Vec::new() });
            assert!(bound.is_valid_for(culprit_portable_roster::engine_ids::MSSQL));
            assert_eq!(bound.sources[0].state, expected_state);
            assert_eq!(bound.sources[0].stopped, expected_stop);
            assert!(bound.observations.is_empty());
            assert!(bound.read_complete);
        }

        // Signal wait exceeding total wait is retained as raw input with resource_wait_time_ms() == None.
        let inconsistent = bind_wait_counters(WaitCounterRead {
            context: None,
            coverage: StateSourceCoverage::collected(source_id::WAITS.into(), 1),
            observations: vec![sample("WRITELOG", MeasurementScope::Server, 1, 1, 2)],
        });
        assert!(inconsistent.is_valid_for(culprit_portable_roster::engine_ids::MSSQL));
        assert_eq!(inconsistent.observations[0].wait_time_ms, "1");
        assert_eq!(inconsistent.observations[0].signal_wait_time_ms, "2");
        assert_eq!(inconsistent.observations[0].resource_wait_time_ms(), None);
        assert_eq!(inconsistent.observations[0].reset, ResetMarker::Unknown);
    }
}

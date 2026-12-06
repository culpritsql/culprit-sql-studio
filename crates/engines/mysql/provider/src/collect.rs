//! Snapshot orchestration: collect independent source groups and account for their coverage once.
use crate::{
    catalog::{columns, foreign_keys, indexes, measure_innodb_catalog, replica_role, settings, tables},
    connect::{Connector, Scope},
    probe::probe,
    read::{OwnedRead, ReadSession},
    sources,
    workload::collect_workload,
};
use culprit_model::{
    Capability, Coverage, DatabaseIdentity, Error, ErrorCode, ErrorDetail, MissingCapability, Result, SourceState,
    UtcInstant,
    catalog::Setting,
    snapshot::{Environment, SnapshotBase, SnapshotBaseFields},
};
use culprit_model::{WorkloadKind, snapshot_options::SnapshotOptions};
use culprit_mysql_knowledge::scan::{MysqlAcquisition, statement_outcomes::StatementOutcomeRead};
use culprit_protocol::{CollectionStop, SourceShutdown};
use std::time::Instant;

const PS_GRANT: &str = "GRANT SELECT ON performance_schema.* TO";

/// Collect a full snapshot. Each collector that fails becomes a note; only an unreachable server is an error.
pub async fn acquire(
    connector: &std::sync::Arc<Connector>,
    environment: Environment,
    connection: &str,
    options: &SnapshotOptions,
    validate_event_wire: crate::ScanEventWireValidation,
) -> Result<MysqlAcquisition> {
    let reader = ReadSession::application(connector.clone(), Scope::Server);
    acquire_with_event_validation(connector, environment, connection, options, reader, validate_event_wire).await
}

#[cfg(test)]
pub(crate) async fn acquire_with_reader(
    connector: &std::sync::Arc<Connector>,
    environment: Environment,
    connection: &str,
    options: &SnapshotOptions,
    reader: impl OwnedRead,
) -> Result<MysqlAcquisition> {
    acquire_with_event_validation(
        connector,
        environment,
        connection,
        options,
        reader,
        culprit_core::telemetry::check_mysql_event_wire_size,
    )
    .await
}

async fn acquire_with_event_validation(
    connector: &std::sync::Arc<Connector>,
    environment: Environment,
    connection: &str,
    options: &SnapshotOptions,
    mut reader: impl OwnedRead,
    validate_event_wire: crate::ScanEventWireValidation,
) -> Result<MysqlAcquisition> {
    options.require_default_workload_population()?;
    let started = Instant::now();
    let probe = match probe(&mut reader, connector).await {
        Ok(probe) => probe,
        Err(error) => return crate::read::confirmed_result(&mut reader, Err(error)).await,
    };
    let taken_at = match UtcInstant::parse(&probe.now) {
        Ok(taken_at) => taken_at,
        Err(error) => return crate::read::confirmed_result(&mut reader, Err(error)).await,
    };
    let db = probe.database.clone();
    // Metadata readers share one native owner. A scan does not multiply pressure with parallel source connections.
    let workload = collect_workload(&mut reader, connector, &probe, options).await;
    let tables_result = tables(&mut reader, &db).await;
    let columns_result = columns(&mut reader, &db).await;
    let indexes_result = indexes(&mut reader, &db, &probe).await;
    let fks_result = foreign_keys(&mut reader, &db).await;
    let mut settings_result = settings(&mut reader, probe.flavor).await;
    if let (Ok(settings), Some(role)) = (settings_result.as_mut(), replica_role(&mut reader, &probe).await) {
        settings.push(Setting {
            name: culprit_model::catalog::REPLICA_SETTING.into(),
            value: role.into(),
            default_value: None,
            scope: "server".into(),
        });
    }
    let waits_result = crate::pressure::waits(&mut reader).await;
    let (pressure, pressure_coverage) = crate::pressure::collect(&mut reader).await;

    let mut server = probe.server_info(connector.owner.spec());
    // What the sources could read, starting from what the probe found (`culprit_core::Coverage`).
    let mut coverage = Coverage::with(std::mem::take(&mut server.capabilities), std::mem::take(&mut server.missing));
    if options.collect_shared_resources {
        coverage.shared_resource_details_unavailable_in(connector.owner.label());
    }
    if options.collect_request_memory {
        coverage.request_memory_unavailable_in(connector.owner.label());
    }

    let mut source_waits = Vec::new();
    let mut statement_work = StatementOutcomeRead::default();
    let mut workload = match workload {
        Ok(Some(collected)) => {
            if let Some(counters) = collected.statement_work {
                statement_work = counters;
            }
            coverage.completed(&sources::STATEMENTS, collected.workload.queries.len());
            source_waits = collected.waits;
            for (collector, message) in collected.notes {
                coverage.note(collector, message);
            }
            if collected.workload.kind == Some(WorkloadKind::SlowLog) {
                coverage.delivered(Capability::SlowLog);
            }
            let planned = collected.workload.queries.iter().any(|q| q.plan.is_some());
            if planned {
                coverage.delivered(Capability::QueryPlans);
            } else if let Some((reason, fix)) = collected.no_plans {
                let mut missing = MissingCapability::new(Capability::QueryPlans, reason);
                if let Some(fix) = fix {
                    missing = missing.with_fix(fix);
                }
                coverage.lost_capability(missing);
            } else {
                coverage.withdraw(Capability::QueryPlans);
            }
            Some(collected.workload)
        }
        Ok(None) => {
            coverage.recorded_message(
                &sources::STATEMENTS,
                SourceState::Unavailable,
                culprit_model::message!("provider.mysql.statements.unavailable"),
            );
            None
        }
        Err(e) => {
            record_statement_failure(
                &mut coverage,
                &mut statement_work,
                e,
                probe.performance_schema,
                &probe.grant_target(),
            );
            None
        }
    };

    // Each source through `Coverage::read`: one that fails is a note and its capabilities locked (`sources`).
    let indexes_out = coverage
        .read(&sources::INDEXES, indexes_result)
        .map(|(indexes, usage_note)| {
            coverage.completed(&sources::INDEXES, indexes.len());
            if let Some(message) = usage_note {
                coverage.note("index_usage", message.clone());
                coverage.lost(Capability::IndexUsage, message, Some(format!("{PS_GRANT} {};", probe.grant_target())));
            }
            indexes
        })
        .unwrap_or_default();
    let tables_out = coverage.read_rows(&sources::TABLES, tables_result).unwrap_or_default();
    let columns_out = coverage.read_rows(&sources::COLUMNS, columns_result).unwrap_or_default();
    let fks_out = coverage.read_rows(&sources::FOREIGN_KEYS, fks_result).unwrap_or_default();
    coverage.merge(pressure_coverage);
    let waits_out = coverage.read_rows(&sources::WAITS, waits_result).unwrap_or_default();
    if !waits_out.is_empty() {
        coverage.delivered(Capability::WaitStats);
    }
    let settings_out = coverage.read_rows(&sources::SETTINGS, settings_result).unwrap_or_default();
    let pressure_out = Some(pressure);
    let mut wait_categories = std::collections::BTreeMap::new();
    let waits = if waits_out.is_empty() {
        source_waits
    } else {
        waits_out
            .into_iter()
            .enumerate()
            .map(|(index, wait)| {
                let label = wait.category;
                let portable = wait.into_portable();
                if portable.category.is_none_or(|class| class.category() != label) {
                    wait_categories.insert(index, label.into());
                }
                portable
            })
            .collect()
    };

    let sources = coverage.outcomes();
    let (have, missing, notes) = coverage.finish();
    server.capabilities = have;
    server.missing = missing;

    let identity =
        DatabaseIdentity::server(culprit_mysql_knowledge::ID, &server.database, &connector.host, connector.port, None);
    let mut base = SnapshotBaseFields {
        id: probe.now.replace(['-', ':'], ""),
        connection: connection.into(),
        environment,
        taken_at,
        duration_ms: 0.0,
        server,
        identity: Some(identity.clone()),
        runtime_populations: None,
        workload: None,
        query_families: Vec::new(),
        tables: tables_out,
        indexes: indexes_out,
        columns: columns_out,
        foreign_keys: fks_out,
        missing_indexes: Vec::new(),
        statistics: Vec::new(),
        constraints: Vec::new(),
        histograms: None,
        settings: settings_out,
        waits,
        resources: Vec::new(),
        pressure: pressure_out,
        deadlocks: None,
        evictions_before: None,
        sizes_before: None,
        scan_request: Some(options.summary()),
        notes,
        sources,
    };
    let readings = crate::signals::collect(&mut reader, &probe, &mut base, workload.as_mut(), identity.into()).await;
    measure_innodb_catalog(&mut reader, &probe, &mut base.tables, &mut base.indexes).await;
    let shutdown = reader.close().await;
    if shutdown != SourceShutdown::Quiescent {
        statement_work =
            StatementOutcomeRead::unavailable(ErrorCode::QueryFailed, Some(CollectionStop::CancellationUnconfirmed));
    }
    let mut originals = readings.settle(&mut base, shutdown);
    originals.statement_work = statement_work;
    originals.wait_categories = wait_categories;
    // Each optional read has its own bounds and custody. Uncertain ordinary shutdown prevents a new operation.
    if shutdown == SourceShutdown::Quiescent {
        let (failures, coverage) =
            crate::native_failures::collect(connector.clone(), options.collect_native_failures, &probe).await;
        originals.error_log = failures;
        record_coverage(&mut base, coverage);
        if options.collect_native_failures {
            let (events, coverage) = crate::jobs::collect(connector.clone(), validate_event_wire).await;
            originals.events = events;
            record_coverage(&mut base, coverage);
        }
        let (memory, coverage) =
            crate::session_memory::collect(connector.clone(), options.collect_session_memory, &probe).await;
        originals.session_memory = memory;
        record_coverage(&mut base, coverage);
    } else {
        let mut coverage = Coverage::default();
        for (requested, source) in [
            (options.collect_native_failures, &sources::NATIVE_FAILURES),
            (options.collect_native_failures, &sources::SCHEDULED_EVENTS),
            (options.collect_session_memory, &sources::SESSION_MEMORY),
        ] {
            if requested {
                coverage.source_failed(source, &CollectionStop::CancellationUnconfirmed.error());
            }
        }
        record_coverage(&mut base, coverage);
    }
    base.duration_ms = started.elapsed().as_secs_f64() * 1000.0;
    base.workload = workload;
    MysqlAcquisition::new(SnapshotBase::assemble(base, Coverage::default())?, originals, shutdown)
}

pub(crate) fn record_coverage(base: &mut SnapshotBaseFields, coverage: Coverage) {
    coverage.apply_to(&mut base.server, &mut base.notes, &mut base.sources);
}

/// A slow-log failure belongs to that source, not the disabled Performance Schema counter source.
fn record_statement_failure(
    coverage: &mut Coverage,
    counters: &mut StatementOutcomeRead,
    error: Error,
    performance_schema: bool,
    grant_target: &str,
) {
    if performance_schema {
        let stopped = match &error.detail {
            Some(ErrorDetail::CollectionStopped(stop)) => Some(*stop),
            _ => None,
        };
        *counters = StatementOutcomeRead::unavailable(error.code, stopped);
    }
    let error = statement_error(error, performance_schema, grant_target);
    coverage.source_failed(&sources::STATEMENTS, &error);
}

fn statement_error(error: Error, performance_schema: bool, grant_target: &str) -> Error {
    if error.code != ErrorCode::PermissionDenied || matches!(error.detail, Some(ErrorDetail::CollectionStopped(_))) {
        return error;
    }
    let grant = if performance_schema { PS_GRANT } else { "GRANT SELECT ON mysql.slow_log TO" };
    error.with_hint(format!("{grant} {grant_target};"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ScanReader {
        shutdown: SourceShutdown,
        deny_waits: bool,
        closes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl crate::read::QueryRead for ScanReader {
        async fn read(&mut self, sql: &str, _: Vec<mysql_async::Value>, _: usize) -> Result<Vec<crate::rows::Rec>> {
            use crate::rows::Rec;
            use mysql_async::Value;
            if sql.contains("@@version_comment AS comment") {
                return Ok(vec![Rec::from_values(vec![
                    ("database_name", Value::from("shop")),
                    ("version", Value::from("8.4.11")),
                    ("now", Value::from("2026-03-04T12:00:00Z")),
                    ("log_output", Value::from("FILE")),
                    ("user_name", Value::from("observer@localhost")),
                ])]);
            }
            if sql.contains("SHOW REPLICA STATUS") {
                return Ok(vec![Rec::from_values(vec![
                    ("Channel_Name", Value::from("orders")),
                    ("Source_Host", Value::from("upstream.example.invalid")),
                    ("Replica_IO_Running", Value::from("Yes")),
                    ("Replica_SQL_Running", Value::from("Yes")),
                    ("Seconds_Behind_Source", Value::UInt(3_630)),
                    ("SQL_Delay", Value::UInt(3_600)),
                    ("Read_Source_Log_Pos", Value::UInt(9_007_199_254_740_993)),
                ])]);
            }
            if sql.contains("SHOW GLOBAL STATUS") && sql.contains("Aborted_connects") {
                return Ok(vec![Rec::from_values(vec![
                    ("variable_name", Value::from("Aborted_connects")),
                    ("value", Value::UInt(0)),
                ])]);
            }
            if sql.contains("events_waits_summary_global_by_event_name") {
                if self.deny_waits {
                    return Err(Error::new(ErrorCode::PermissionDenied, "fixture waits denied"));
                }
                return Ok(vec![Rec::from_values(vec![
                    ("event", Value::from("wait/io/table/fixture")),
                    ("wait_ps", Value::UInt(10_000_000_000)),
                    ("tasks", Value::UInt(2)),
                ])]);
            }
            Ok(Vec::new())
        }

        async fn explain(&mut self, _: &str) -> Result<Option<crate::rows::Rec>> {
            panic!("the fixture has no recorded statements")
        }
    }

    #[async_trait::async_trait]
    impl OwnedRead for ScanReader {
        fn query_count(&self) -> u32 {
            0
        }

        fn read_metrics(&self) -> Option<culprit_read::ClientReadMetrics> {
            None
        }

        async fn close(&mut self) -> SourceShutdown {
            self.closes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.shutdown
        }
    }

    fn fixture_route() -> std::sync::Arc<Connector> {
        std::sync::Arc::new(
            Connector::new(&culprit_protocol::connection::ConnectionSpec {
                engine: Some(culprit_mysql_knowledge::ID),
                host: "db.example.invalid".into(),
                port: Some(1),
                database: Some("shop".into()),
                user: Some("observer".into()),
                password: Some("unused".into()),
                ..Default::default()
            })
            .unwrap(),
        )
    }

    #[tokio::test]
    async fn live_acquisition_composes_exact_native_points_and_fences_uncertain_shutdown() {
        use culprit_core::telemetry::ReplicationFact;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let route = fixture_route();
        static OTHER_ID: culprit_model::EngineId = culprit_model::EngineId::from_static("external-fixture");
        static OTHER: culprit_model::Profile =
            culprit_model::Profile { id: &OTHER_ID, ..culprit_mysql_portable::PROFILE };
        let roster = culprit_model::Roster::new([&culprit_mysql_portable::PROFILE, &OTHER], &[]).unwrap();
        for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
            let confirmed = shutdown == SourceShutdown::Quiescent;
            let options = SnapshotOptions {
                plans: 0,
                collect_native_failures: !confirmed,
                collect_session_memory: !confirmed,
                ..Default::default()
            };
            let closes = Arc::new(AtomicUsize::new(0));
            let acquire = || {
                acquire_with_reader(
                    &route,
                    Environment::Local,
                    "example",
                    &options,
                    ScanReader { shutdown, deny_waits: true, closes: closes.clone() },
                )
            };
            let sealed = culprit_core::SnapshotAcquisition::from_mysql(acquire().await.unwrap());
            assert_eq!(closes.load(Ordering::SeqCst), 1);
            let owner = roster.require(&culprit_mysql_knowledge::ID).unwrap();
            let foreign = roster.require(&OTHER_ID).unwrap();
            assert!(sealed.compose(foreign, &roster).is_err());
            let snapshot = culprit_core::SnapshotAcquisition::from_mysql(acquire().await.unwrap())
                .compose(owner, &roster)
                .unwrap();
            assert_eq!(closes.load(Ordering::SeqCst), 2);
            assert_eq!(snapshot.taken_at, "2026-03-04T12:00:00Z");
            assert_eq!(snapshot.database_identity().database, "shop");
            assert_eq!(snapshot.source_outcome(sources::WAITS.name).unwrap().state, SourceState::Unavailable);
            let pressure = snapshot.pressure.as_ref().unwrap();
            let channels = pressure.native.replication.as_ref().unwrap();
            let connections = pressure.native.connection_outcomes.as_ref().unwrap();
            assert!(channels.is_valid() && connections.is_valid());
            if confirmed {
                assert_eq!(pressure.replicas[0].lag_seconds, Some(30.0));
                let ReplicationFact::Native(channel) = &channels.observations[0].fact else { panic!("native channel") };
                assert_eq!(
                    channel
                        .measurements
                        .counters
                        .iter()
                        .find(|counter| counter.key == "received-source-log-position")
                        .unwrap()
                        .value
                        .integer(),
                    Some(9_007_199_254_740_993)
                );
                assert_eq!(connections.observations[0].counters.counters[0].value.integer(), Some(0));
                assert_eq!(connections.sources[0].state, SourceState::Partial);
                let view = culprit_core::ResolvedSnapshot::open(&snapshot, &roster, owner).unwrap();
                let shared = culprit_core::redact::redact_snapshot_in(&view).unwrap();
                let published = serde_json::to_string(&shared.pressure).unwrap();
                assert!(!published.contains("upstream.example.invalid"));
                assert!(published.contains("9007199254740993"));
            } else {
                assert!(
                    pressure.replicas.is_empty()
                        && channels.observations.is_empty()
                        && connections.observations.is_empty()
                );
                assert_eq!(channels.sources[0].stopped, Some(CollectionStop::CancellationUnconfirmed));
                assert_eq!(connections.sources[0].stopped, Some(CollectionStop::CancellationUnconfirmed));
                for source in [&sources::NATIVE_FAILURES, &sources::SCHEDULED_EVENTS, &sources::SESSION_MEMORY] {
                    assert_eq!(snapshot.source_outcome(source.name).unwrap().state, SourceState::Unavailable);
                }
            }
        }
    }

    #[tokio::test]
    async fn portable_scan_preserves_the_native_table_wait_label_at_host_binding() {
        let options = SnapshotOptions { plans: 0, top_queries: 7, ..Default::default() };
        let input = acquire_with_reader(
            &fixture_route(),
            Environment::Local,
            "example",
            &options,
            ScanReader { shutdown: SourceShutdown::Quiescent, deny_waits: false, closes: Default::default() },
        )
        .await
        .unwrap();
        assert_eq!(input.base().fields().scan_request.as_ref().unwrap().top_queries, 7);
        assert_eq!(input.base().fields().waits[0].category, None);
        let roster = crate::native_roster();
        let draft = culprit_core::SnapshotAcquisition::from_mysql(input)
            .compose(roster.require(&culprit_mysql_knowledge::ID).unwrap(), &roster)
            .unwrap();
        assert_eq!(draft.waits[0].category, "Table IO");
        assert_eq!(draft.waits[0].wait_ms, Some(10.0));
        assert_eq!(draft.waits[0].tasks, Some(2.0));
    }

    #[test]
    fn workload_permission_guidance_names_the_source_that_actually_failed() {
        for (instrumented, privilege) in [(true, "performance_schema.*"), (false, "mysql.slow_log")] {
            let mut coverage = Coverage::with(vec![Capability::PerformanceSchema], vec![]);
            let mut counters = StatementOutcomeRead::default();
            record_statement_failure(
                &mut coverage,
                &mut counters,
                Error::new(ErrorCode::PermissionDenied, "native permission denied"),
                instrumented,
                "'monitor'@'%'",
            );
            let outcome =
                coverage.outcomes().into_iter().find(|outcome| outcome.source == sources::STATEMENTS.name).unwrap();
            assert_eq!(outcome.state, SourceState::Unavailable);
            assert_eq!(outcome.reason_text(), Some("native permission denied"));
            let (context, source, points) = counters.into_parts();
            assert_eq!(source.source, crate::native::statements::SOURCE);
            assert_eq!(
                source.error_code,
                Some(if instrumented { ErrorCode::PermissionDenied } else { ErrorCode::Unsupported })
            );
            assert!(source.is_valid() && context.is_none() && points.is_empty());
            let (_, missing, _) = coverage.finish();
            assert_eq!(
                missing[0].fix.as_ref().map(culprit_model::LocalizedText::text),
                Some(format!("GRANT SELECT ON {privilege} TO 'monitor'@'%';").as_str())
            );
        }
    }

    #[test]
    fn timeout_fence_and_invalid_data_outcomes_preserve_their_cause_instead_of_suggesting_a_grant() {
        let mut errors = [
            CollectionStop::TimedOut,
            CollectionStop::Cancelled,
            CollectionStop::CancellationUnconfirmed,
            CollectionStop::RowLimit,
            CollectionStop::InvalidPage,
        ]
        .into_iter()
        .map(CollectionStop::error)
        .collect::<Vec<_>>();
        errors.extend(
            [ErrorCode::ConnectionFailed, ErrorCode::AuthFailed, ErrorCode::QueryFailed, ErrorCode::Timeout]
                .into_iter()
                .map(|code| Error::new(code, "native source failed")),
        );
        errors.push(
            Error::new(ErrorCode::PermissionDenied, "typed terminal stop")
                .with_detail(ErrorDetail::CollectionStopped(CollectionStop::Cancelled)),
        );
        for original in errors {
            let original = original.with_hint("native recovery guidance");
            for instrumented in [false, true] {
                let error = statement_error(original.clone(), instrumented, "'monitor'@'%'");
                assert_eq!(
                    (error.code, error.detail, &error.message, &error.hint),
                    (original.code, original.detail, &original.message, &original.hint)
                );
                let mut coverage = Coverage::with(vec![Capability::PerformanceSchema], vec![]);
                let mut counters = StatementOutcomeRead::default();
                record_statement_failure(&mut coverage, &mut counters, original.clone(), instrumented, "'monitor'@'%'");
                let outcome =
                    coverage.outcomes().into_iter().find(|outcome| outcome.source == sources::STATEMENTS.name).unwrap();
                assert_eq!(outcome.state, SourceState::Unavailable);
                let (context, source, points) = counters.into_parts();
                assert_eq!(source.error_code, Some(if instrumented { original.code } else { ErrorCode::Unsupported }));
                let stopped = match &original.detail {
                    Some(ErrorDetail::CollectionStopped(stop)) if instrumented => Some(*stop),
                    _ => None,
                };
                assert_eq!(source.stopped, stopped);
                assert!(source.is_valid() && context.is_none() && points.is_empty());
                let (_, missing, _) = coverage.finish();
                assert_eq!(
                    missing[0].fix.as_ref().map(culprit_model::LocalizedText::text),
                    Some("native recovery guidance")
                );
            }
        }
    }
}

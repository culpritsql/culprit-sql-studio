//! Snapshot orchestration: collect independent source groups and account for their coverage once.
use super::{
    catalog::{columns, foreign_keys, indexes, measure_innodb_catalog, replica_role, settings, tables},
    probe::probe,
    workload::collect_workload,
};
use crate::reads::{
    session::{QueryRead, Scope, SessionHost},
    sources,
};
use crate::scan::{
    MysqlAcquisition,
    signals::{PS_GRANT, statement_permission_hint},
    statement_outcomes::StatementOutcomeRead,
};
use culprit_model::{
    Capability, Coverage, DatabaseIdentity, Error, ErrorCode, ErrorDetail, MissingCapability, Result, SourceState,
    UtcInstant,
    catalog::Setting,
    snapshot::{Environment, SnapshotBase, SnapshotBaseFields},
};
use culprit_model::{WorkloadKind, snapshot_options::SnapshotOptions};
use culprit_protocol::SettledSession;
use culprit_protocol::{CollectionStop, SourceShutdown};
use std::time::Instant;

pub type ScanEventWireValidation =
    fn(&crate::jobs::EventAcquisition, &culprit_protocol::CollectionBudget) -> Result<()>;

/// Collect a full snapshot. Each collector that fails becomes a note; only an unreachable server is an error.
pub async fn acquire(
    host: &std::sync::Arc<impl SessionHost>,
    environment: Environment,
    connection: &str,
    options: &SnapshotOptions,
    validate_event_wire: ScanEventWireValidation,
) -> Result<MysqlAcquisition> {
    let reader = host.application(Scope::Server);
    acquire_with_event_validation(host, environment, connection, options, reader, validate_event_wire).await
}

#[cfg(any(test, feature = "native-test-support"))]
pub async fn acquire_with_reader(
    host: &std::sync::Arc<impl SessionHost>,
    environment: Environment,
    connection: &str,
    options: &SnapshotOptions,
    reader: impl QueryRead + SettledSession,
) -> Result<MysqlAcquisition> {
    acquire_with_event_validation(host, environment, connection, options, reader, |_, _| {
        unreachable!("these scripted scans have no scheduled-event capture")
    })
    .await
}

async fn acquire_with_event_validation(
    host: &std::sync::Arc<impl SessionHost>,
    environment: Environment,
    connection: &str,
    options: &SnapshotOptions,
    mut reader: impl QueryRead + SettledSession,
    validate_event_wire: ScanEventWireValidation,
) -> Result<MysqlAcquisition> {
    options.require_default_workload_population()?;
    let started = Instant::now();
    let probe = match probe(&mut reader, host.target()).await {
        Ok(probe) => probe,
        Err(error) => return crate::reads::session::confirmed_result(&mut reader, Err(error)).await,
    };
    let taken_at = match UtcInstant::parse(&probe.now) {
        Ok(taken_at) => taken_at,
        Err(error) => return crate::reads::session::confirmed_result(&mut reader, Err(error)).await,
    };
    let db = probe.database.clone();
    // Metadata readers share one native owner. A scan does not multiply pressure with parallel source connections.
    let workload = collect_workload(&mut reader, host, &probe, options).await;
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
    let waits_result = crate::reads::acquire::pressure::waits(&mut reader).await;
    let (pressure, pressure_coverage) = crate::reads::acquire::pressure::collect(&mut reader).await;

    let mut server = probe.server_info(host.owner().spec());
    // What the sources could read, starting from what the probe found (`Coverage`).
    let mut coverage = Coverage::with(std::mem::take(&mut server.capabilities), std::mem::take(&mut server.missing));
    if options.collect_shared_resources {
        coverage.shared_resource_details_unavailable_in(host.owner().label());
    }
    if options.collect_request_memory {
        coverage.request_memory_unavailable_in(host.owner().label());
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
                probe.grant_target().ok().as_deref(),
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
                coverage.lost(
                    Capability::IndexUsage,
                    message,
                    probe.grant_target().ok().map(|target| format!("{PS_GRANT} {target};")),
                );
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

    let identity = DatabaseIdentity::server(crate::ID, &server.database, host.target().host, host.target().port, None);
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
    let readings =
        crate::reads::acquire::signals::collect(&mut reader, &probe, &mut base, workload.as_mut(), identity.into())
            .await;
    measure_innodb_catalog(&mut reader, &probe, &mut base.tables, &mut base.indexes).await;
    let shutdown = reader.settle_session().await;
    if shutdown != SourceShutdown::Quiescent {
        statement_work =
            StatementOutcomeRead::unavailable(ErrorCode::QueryFailed, Some(CollectionStop::CancellationUnconfirmed));
    }
    let mut originals = readings.settle(&mut base, shutdown);
    originals.statement_work = statement_work;
    originals.wait_categories = wait_categories;
    let mut additional = OptionalReads { host: host.as_ref(), base: &mut base, shutdown };
    originals.error_log = additional
        .read(
            &sources::NATIVE_FAILURES,
            options.collect_native_failures,
            super::native_failures::collect(host.clone(), options.collect_native_failures, &probe),
        )
        .await;
    if options.collect_native_failures {
        originals.events = additional
            .read(&sources::SCHEDULED_EVENTS, true, super::events::collect(host.clone(), validate_event_wire))
            .await;
    }
    originals.session_memory = additional
        .read(
            &sources::SESSION_MEMORY,
            options.collect_session_memory,
            super::session_memory::collect(host.clone(), options.collect_session_memory, &probe),
        )
        .await;
    let shutdown = additional.shutdown;
    base.duration_ms = started.elapsed().as_secs_f64() * 1000.0;
    base.workload = workload;
    MysqlAcquisition::new(SnapshotBase::assemble(base, Coverage::default())?, originals, shutdown)
}

/// Keep the original shutdown result and latch any later uncertainty before polling another source.
struct OptionalReads<'a, H> {
    host: &'a H,
    base: &'a mut SnapshotBaseFields,
    shutdown: SourceShutdown,
}
impl<H: SessionHost> OptionalReads<'_, H> {
    async fn read<T>(
        &mut self,
        source: &culprit_model::Source,
        requested: bool,
        acquire: impl std::future::Future<Output = (Option<T>, Coverage)>,
    ) -> Option<T> {
        if self.shutdown != SourceShutdown::Quiescent {
            if requested {
                let mut coverage = Coverage::default();
                coverage.source_failed(source, &CollectionStop::CancellationUnconfirmed.error());
                record_coverage(self.base, coverage);
            }
            return None;
        }
        let (snapshot, coverage) = acquire.await;
        self.shutdown = self.host.source_shutdown();
        record_coverage(self.base, coverage);
        snapshot
    }
}

pub fn record_coverage(base: &mut SnapshotBaseFields, coverage: Coverage) {
    coverage.apply_to(&mut base.server, &mut base.notes, &mut base.sources);
}

/// A slow-log failure belongs to that source, not the disabled Performance Schema counter source.
fn record_statement_failure(
    coverage: &mut Coverage,
    counters: &mut StatementOutcomeRead,
    error: Error,
    performance_schema: bool,
    grant_target: Option<&str>,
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

fn statement_error(error: Error, performance_schema: bool, grant_target: Option<&str>) -> Error {
    if error.code != ErrorCode::PermissionDenied || matches!(error.detail, Some(ErrorDetail::CollectionStopped(_))) {
        return error;
    }
    match grant_target {
        Some(target) => error.with_hint(statement_permission_hint(performance_schema, target)),
        None => error,
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod scan_fixture;

#[cfg(test)]
mod tests {
    use super::*;

    use super::scan_fixture::{ScanReader, fixture_route};

    #[test]
    fn an_unconfirmed_optional_session_fences_all_later_sources() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        crate::reads::testing::complete(async {
            let closes = Arc::new(AtomicUsize::new(0));
            let route = scan_fixture::Fixture::with_unconfirmed_followup(closes.clone());
            let options = SnapshotOptions {
                plans: 0,
                collect_native_failures: true,
                collect_session_memory: true,
                ..Default::default()
            };
            let (base, originals, shutdown) = acquire_with_reader(
                &route,
                Environment::Local,
                "example",
                &options,
                ScanReader { shutdown: SourceShutdown::Quiescent, deny_waits: false, closes: Arc::default() },
            )
            .await
            .unwrap()
            .into_parts();
            assert_eq!(closes.load(Ordering::SeqCst), 1);
            assert_eq!(shutdown, SourceShutdown::Unconfirmed);
            assert!(originals.events.is_none() && originals.session_memory.is_none());
            assert_eq!(base.source_outcome(sources::SCHEDULED_EVENTS.name).unwrap().state, SourceState::Unavailable);
            assert_eq!(base.source_outcome(sources::SESSION_MEMORY.name).unwrap().state, SourceState::Unavailable);
        });
    }

    #[test]
    fn live_acquisition_keeps_exact_native_points_and_fences_uncertain_shutdown() {
        crate::reads::testing::complete(async {
            use std::sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            };
            let route = fixture_route();
            for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
                let confirmed = shutdown == SourceShutdown::Quiescent;
                let options = SnapshotOptions {
                    plans: 0,
                    collect_native_failures: !confirmed,
                    collect_session_memory: !confirmed,
                    ..Default::default()
                };
                let closes = Arc::new(AtomicUsize::new(0));
                let (base, originals, recorded_shutdown) = acquire_with_reader(
                    &route,
                    Environment::Local,
                    "example",
                    &options,
                    ScanReader { shutdown, deny_waits: true, closes: closes.clone() },
                )
                .await
                .unwrap()
                .into_parts();
                assert_eq!(closes.load(Ordering::SeqCst), 1);
                assert_eq!(recorded_shutdown, shutdown);
                assert_eq!(base.fields().taken_at.as_str(), "2026-03-04T12:00:00Z");
                assert_eq!(base.fields().identity.as_ref().unwrap().database, "shop");
                assert_eq!(base.source_outcome(sources::WAITS.name).unwrap().state, SourceState::Unavailable);
                let channels = originals.channels.unwrap();
                let connections = originals.connections.unwrap();
                assert!(channels.is_valid() && connections.is_valid());
                if confirmed {
                    assert_eq!(channels.replicas()[0].lag_seconds, Some(30.0));
                    assert_eq!(
                        channels.channels[0]
                            .counters
                            .iter()
                            .find(|counter| counter.key == "received-source-log-position")
                            .unwrap()
                            .value
                            .integer(),
                        Some(9_007_199_254_740_993)
                    );
                    assert_eq!(connections.counters[0].counters[0].value.integer(), Some(0));
                    assert_eq!(connections.source.state, SourceState::Partial);
                } else {
                    assert!(
                        channels.replicas().is_empty()
                            && channels.channels.is_empty()
                            && connections.counters.is_empty()
                    );
                    assert_eq!(channels.source.stopped, Some(CollectionStop::CancellationUnconfirmed));
                    assert_eq!(connections.source.stopped, Some(CollectionStop::CancellationUnconfirmed));
                    for source in [&sources::NATIVE_FAILURES, &sources::SCHEDULED_EVENTS, &sources::SESSION_MEMORY] {
                        assert_eq!(base.source_outcome(source.name).unwrap().state, SourceState::Unavailable);
                    }
                }
            }
        });
    }

    #[test]
    fn portable_scan_preserves_the_native_table_wait_label_for_host_binding() {
        crate::reads::testing::complete(async {
            let options = SnapshotOptions { plans: 0, top_queries: 7, ..Default::default() };
            let (base, originals, shutdown) = acquire_with_reader(
                &fixture_route(),
                Environment::Local,
                "example",
                &options,
                ScanReader { shutdown: SourceShutdown::Quiescent, deny_waits: false, closes: Default::default() },
            )
            .await
            .unwrap()
            .into_parts();
            assert_eq!(shutdown, SourceShutdown::Quiescent);
            assert_eq!(base.fields().scan_request.as_ref().unwrap().top_queries, 7);
            let wait = &base.fields().waits[0];
            assert_eq!(wait.category, None);
            assert_eq!(originals.wait_categories.get(&0).map(String::as_str), Some("Table IO"));
            assert_eq!(wait.wait_ms, Some(10.0));
            assert_eq!(wait.tasks, Some(2.0));
        });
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
                Some("'monitor'@'%'"),
            );
            let outcome =
                coverage.outcomes().into_iter().find(|outcome| outcome.source == sources::STATEMENTS.name).unwrap();
            assert_eq!(outcome.state, SourceState::Unavailable);
            assert_eq!(outcome.reason_text(), Some("native permission denied"));
            let (context, source, points) = counters.into_parts();
            assert_eq!(source.source, crate::reads::native::statements::SOURCE);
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
                let error = statement_error(original.clone(), instrumented, Some("'monitor'@'%'"));
                assert_eq!(
                    (error.code, error.detail, &error.message, &error.hint),
                    (original.code, original.detail, &original.message, &original.hint)
                );
                let mut coverage = Coverage::with(vec![Capability::PerformanceSchema], vec![]);
                let mut counters = StatementOutcomeRead::default();
                record_statement_failure(
                    &mut coverage,
                    &mut counters,
                    original.clone(),
                    instrumented,
                    Some("'monitor'@'%'"),
                );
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

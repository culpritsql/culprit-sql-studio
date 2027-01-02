//! Snapshot orchestration: collect independent source groups and account for their coverage once.
use super::{
    catalog::{
        columns, foreign_keys, indexes, measure_innodb_catalog, replica_role, settings, tables, writes_by_table,
    },
    checked::{self, CheckedReads},
    digest_status::ServerDigestStatus,
    probe::probe,
    workload::collect_workload,
};
use crate::grants::Grants;
use crate::innodb_transactions::lists::InnodbLists;
use crate::probe::{GrantSource, Probe};
use crate::reads::{
    Flavor, InstanceRead,
    capture::recipes::rights::INSTRUMENTS,
    session::{QueryRead, Scope, SessionHost},
    sources,
};
use crate::scan::{
    MysqlAcquisition, counted::date_counters, pressure::date_metadata_locks, statement_outcomes::StatementOutcomeRead,
};
use culprit_model::{
    Capability, Coverage, DatabaseIdentity, Error, ErrorCode, ErrorDetail, MissingCapability, Result, Source,
    SourceFailure, SourceState, UtcInstant,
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
    let probe = match Grants::read(&mut reader, probe.names()).await {
        Ok(grants) => Probe { grants, ..probe },
        Err(error) => return crate::reads::session::confirmed_result(&mut reader, Err(error)).await,
    };
    let taken_at = match UtcInstant::parse(&probe.now) {
        Ok(taken_at) => taken_at,
        Err(error) => return crate::reads::session::confirmed_result(&mut reader, Err(error)).await,
    };
    let db = probe.database.clone();
    // Metadata readers share one native owner. A scan does not multiply pressure with parallel source connections.
    let digest_status = if probe.performance_schema {
        ServerDigestStatus::read(&mut reader, probe.flavor, &probe.version).await
    } else {
        ServerDigestStatus::default()
    };
    let workload = collect_workload(&mut reader, host, &probe, options, &digest_status).await;
    let mut table_counters = Coverage::default();
    let tables_result = tables(&mut reader, &probe, &mut table_counters).await;
    let columns_result = columns(&mut reader, &db, &probe).await;
    let writes = writes_by_table(tables_result.as_deref().unwrap_or_default());
    let indexes_result = indexes(&mut reader, &db, &probe, &writes).await;
    let fks_result = foreign_keys(&mut reader, &db).await;
    let mut settings_result = settings(&mut reader, probe.flavor).await;
    let role = replica_role(&mut reader, &probe).await;
    if let (Ok(settings), Ok(Some(role))) = (settings_result.as_mut(), &role) {
        settings.push(Setting {
            name: culprit_model::catalog::REPLICA_SETTING.into(),
            value: (*role).into(),
            default_value: None,
            scope: "server".into(),
        });
    }
    let mut lock_list = Coverage::default();
    let (waits_result, metadata_lock_ms) = match crate::reads::acquire::pressure::waits(&mut reader).await {
        Ok(waits) => (Ok(waits.categories), waits.metadata_lock_ms),
        Err(error) => (Err(error), None),
    };
    if waits_result.is_ok() && metadata_lock_ms.is_none() {
        super::deadlocks::lists_table_locks(&mut reader, &mut lock_list).await;
    }
    let lists = InnodbLists::of(probe.flavor, &probe.version);
    let (pressure, pressure_coverage) =
        crate::reads::acquire::pressure::collect(&mut reader, probe.flavor, &probe.grants, metadata_lock_ms, lists)
            .await;

    let mut server = probe.server_info(host.owner().spec());
    // What the sources could read, starting from what the probe found (`Coverage`).
    let mut coverage = Coverage::with(std::mem::take(&mut server.capabilities), std::mem::take(&mut server.missing));
    for (source, error) in &probe.unread {
        coverage.source_failed(source, error);
    }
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
            match &digest_status.prepared {
                // Any statement can be one of these. So no check may say that one doesn't run any more.
                Some(runs) => coverage.partial(&sources::STATEMENTS, runs.message()),
                None => coverage.completed(&sources::STATEMENTS, collected.workload.queries.len()),
            }
            source_waits = collected.waits;
            for (source, error) in collected.unread {
                coverage.source_failed(&source, &error);
            }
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
            coverage.recorded(
                &sources::STATEMENTS,
                SourceState::Unavailable,
                culprit_model::message!("provider.mysql.statements.unavailable"),
            );
            None
        }
        Err(e) => {
            record_statement_failure(&mut coverage, &mut statement_work, &e, &probe);
            None
        }
    };

    // Each source through `Coverage::read`: one that fails is a note and its capabilities locked (`sources`).
    let indexes_out = coverage
        .read(&sources::INDEXES, indexes_result)
        .map(|(indexes, missing_usage)| {
            coverage.completed(&sources::INDEXES, indexes.len());
            if let Some(missing) = missing_usage {
                coverage.note("index_usage", missing.reason.message());
                coverage.lost_capability(missing);
            }
            indexes
        })
        .unwrap_or_default();
    coverage.read(&sources::SERVER_ROLE, role);
    let tables_out = coverage.read_rows(&sources::TABLES, tables_result).unwrap_or_default();
    coverage.merge(table_counters);
    let columns_out = coverage.read_rows(&sources::COLUMNS, columns_result).unwrap_or_default();
    let fks_out = coverage.read_rows(&sources::FOREIGN_KEYS, fks_result).unwrap_or_default();
    coverage.merge(pressure_coverage);
    coverage.merge(lock_list);
    let waits_out = coverage.read_rows(&sources::WAITS, waits_result).unwrap_or_default();
    if !waits_out.is_empty() {
        coverage.delivered(Capability::WaitStats);
    }
    let mut settings_out = coverage.read_rows(&sources::SETTINGS, settings_result).unwrap_or_default();
    if digest_status.partial {
        coverage.note("workload", culprit_model::message!("provider.mysql.workload.digest_status_partial"));
    }
    settings_out.extend(digest_status.settings());
    let pressure_out = Some(pressure);
    let (waits, wait_categories) = if waits_out.is_empty() {
        (source_waits, std::collections::BTreeMap::new())
    } else {
        culprit_model::waits::NamedWait::split(waits_out.into_iter().map(Into::into))
    };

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
        notes: Vec::new(),
        sources: Vec::new(),
        closed: Vec::new(),
    };
    record_coverage(&mut base, coverage, &probe.grants);
    let readings =
        crate::reads::acquire::signals::collect(&mut reader, &probe, &mut base, workload.as_mut(), identity.into())
            .await;
    let mut innodb = Coverage::default();
    measure_innodb_catalog(&mut reader, &probe, &mut base.tables, &mut base.indexes, &mut innodb).await;
    record_coverage(&mut base, innodb, &probe.grants);
    let shutdown = reader.settle_session().await;
    if shutdown != SourceShutdown::Quiescent {
        statement_work =
            StatementOutcomeRead::unavailable(ErrorCode::QueryFailed, Some(CollectionStop::CancellationUnconfirmed));
    }
    let mut originals = readings.settle(&mut base, shutdown, &probe.grants);
    originals.statement_work = statement_work;
    originals.wait_categories = wait_categories;
    let mut additional = OptionalReads { host: host.as_ref(), base: &mut base, grants: &probe.grants, shutdown };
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
    let session_memory = options.requests_source(sources::SESSION_MEMORY.name);
    originals.session_memory = additional
        .read(
            &sources::SESSION_MEMORY,
            session_memory,
            super::session_memory::collect(host.clone(), session_memory, &probe),
        )
        .await;
    let mut checked = CheckedReads::within(checked::TIME);
    for read in InstanceRead::ALL {
        let Some(rows) = read.declared().checked else { continue };
        let asked = checked.read(rows.source(), |left| read.asked(host.clone(), probe.flavor, left));
        originals.checked.extend(additional.read(rows.source(), true, asked).await);
    }
    let shutdown = additional.shutdown;
    base.duration_ms = started.elapsed().as_secs_f64() * 1000.0;
    base.workload = workload;
    if let Some(pressure) = &mut base.pressure {
        date_metadata_locks(pressure, &base.server, base.taken_at.as_str(), base.workload.as_ref());
    }
    date_counters(&mut base);
    MysqlAcquisition::new(SnapshotBase::assemble(base, Coverage::default())?, originals, shutdown)
}

/// Keep the original shutdown result and latch any later uncertainty before polling another source.
struct OptionalReads<'a, H> {
    host: &'a H,
    base: &'a mut SnapshotBaseFields,
    grants: &'a Grants,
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
                record_coverage(self.base, coverage, self.grants);
            }
            return None;
        }
        let (snapshot, coverage) = acquire.await;
        self.shutdown = self.host.source_shutdown();
        record_coverage(self.base, coverage, self.grants);
        snapshot
    }
}

pub fn record_coverage(base: &mut SnapshotBaseFields, coverage: Coverage, grants: &Grants) {
    let flavor = Flavor::of_version(&base.server.version);
    coverage.on_platforms(flavor.platforms()).seen_with(|right| grants.held(right)).apply_to(
        &mut base.server,
        &mut base.notes,
        &mut base.sources,
        &mut base.closed,
    );
}

/// A slow-log failure belongs to that source, not the disabled Performance Schema counter source.
fn record_statement_failure(
    coverage: &mut Coverage,
    counters: &mut StatementOutcomeRead,
    error: &Error,
    probe: &Probe,
) {
    let source = if probe.performance_schema {
        let stopped = match &error.detail {
            Some(ErrorDetail::CollectionStopped(stop)) => Some(*stop),
            _ => None,
        };
        *counters = StatementOutcomeRead::unavailable(SourceFailure::of(error, INSTRUMENTS), stopped);
        GrantSource::PerformanceSchema
    } else {
        GrantSource::SlowLog
    };
    let statements = Source { needs: source.needs(), ..sources::STATEMENTS };
    coverage.source_failed_with_action(&statements, error, probe.read_grant(source, error));
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod scan_fixture;

#[cfg(test)]
mod tests {
    use super::*;

    use super::scan_fixture::{ScanReader, fixture_route};
    use crate::reads::acquire::probe::fixture;
    use crate::reads::session::{Rec, Value};
    use culprit_model::{AdviceDisclosure, MissingRight};
    use culprit_mysql_portable::PROFILE;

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
                ..SnapshotOptions::default().with_optional_source_name(sources::SESSION_MEMORY.name).unwrap()
            };
            let (base, originals, shutdown) = acquire_with_reader(
                &route,
                Environment::Local,
                "example",
                &options,
                ScanReader { shutdown: SourceShutdown::Quiescent, refused: &[], closes: Arc::default() },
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
                let mut options =
                    SnapshotOptions { plans: 0, collect_native_failures: !confirmed, ..Default::default() };
                if !confirmed {
                    options = options.with_optional_source_name(sources::SESSION_MEMORY.name).unwrap();
                }
                let closes = Arc::new(AtomicUsize::new(0));
                let (base, originals, recorded_shutdown) = acquire_with_reader(
                    &route,
                    Environment::Local,
                    "example",
                    &options,
                    ScanReader { shutdown, refused: scan_fixture::WAITS, closes: closes.clone() },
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
    fn a_scan_names_what_it_could_not_read_and_asserts_no_role() {
        let scan = |refused| {
            let (base, _, _) = crate::reads::testing::complete(acquire_with_reader(
                &fixture_route(),
                Environment::Local,
                "example",
                &SnapshotOptions { plans: 0, ..Default::default() },
                ScanReader { shutdown: SourceShutdown::Quiescent, refused, closes: Default::default() },
            ))
            .unwrap()
            .into_parts();
            base
        };
        let expected = [
            sources::SERVER_START,
            sources::PLATFORM,
            sources::SERVER_ROLE,
            sources::TABLE_WRITES,
            sources::FULL_SCANS,
        ];
        let read = scan(&[]);
        assert!(read.fields().settings.iter().any(|setting| setting.name == culprit_model::catalog::REPLICA_SETTING));
        for source in &expected {
            let state = read.source_outcome(source.name).map(|outcome| outcome.state);
            assert_ne!(state, Some(SourceState::Unavailable), "{}", source.name);
        }
        let unread = scan(&[
            "Uptime",
            crate::probe::AURORA_VERSION_SQL,
            crate::probe::INNODB_READ_ONLY_SQL,
            "SHOW REPLICA STATUS",
            crate::catalog::TABLE_IO_SUMMARY_SQL,
            crate::catalog::TABLE_FULL_SCAN_SQL,
        ]);
        assert!(unread.fields().settings.iter().all(|setting| setting.name != culprit_model::catalog::REPLICA_SETTING));
        for source in &expected {
            assert_eq!(unread.source_outcome(source.name).unwrap().state, SourceState::Unavailable, "{}", source.name);
        }
        let usage = |base: &culprit_model::SnapshotBase| {
            base.fields().server.missing.iter().any(|missing| missing.capability == Capability::IndexUsage)
        };
        assert!(usage(&unread));
    }

    /// The fixture's server has the Performance Schema off.
    #[test]
    fn a_scan_says_something_about_every_source_that_a_rule_asks_for() {
        let read = crate::reads::testing::complete(scan_fixture::acquire_scan_fixture(
            &SnapshotOptions { plans: 0, ..Default::default() },
            SourceShutdown::Quiescent,
            false,
        ));
        let (base, _, _) = read.unwrap().into_parts();
        let table_locks = crate::lock_capture::metadata_locks_not_recorded().message();
        let said = |note: &&culprit_model::CollectorNote| note.message.message() == table_locks;
        assert_eq!(base.fields().notes.iter().filter(said).count(), 1, "and how to switch the list of table locks on");
        let policy = crate::analysis_policy::EVIDENCE_POLICY;
        let settings = policy.settings_sources.iter().map(|(source, _)| *source);
        let shared = [
            sources::TABLES,
            sources::INDEXES,
            sources::COLUMNS,
            sources::FOREIGN_KEYS,
            sources::SETTINGS,
            sources::STATEMENTS,
            sources::PARTITIONS,
            sources::HISTOGRAMS,
            sources::SEQUENCE_CAPACITY,
            sources::CLUSTER_HEALTH,
        ];
        for name in shared
            .map(|source| source.name)
            .into_iter()
            .chain(settings)
            .chain(policy.operational_sources.iter().copied())
        {
            assert!(base.source_outcome(name).is_some(), "{name}");
        }
        for source in [sources::QUERY_ERRORS, sources::FILE_LATENCY] {
            let outcome = base.source_outcome(source.name).unwrap();
            assert_eq!(outcome.state, SourceState::Unavailable);
            assert!(outcome.reason_text().unwrap().starts_with("performance_schema is off"), "{}", source.name);
        }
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
                ScanReader { shutdown: SourceShutdown::Quiescent, refused: &[], closes: Default::default() },
            )
            .await
            .unwrap()
            .into_parts();
            assert_eq!(shutdown, SourceShutdown::Quiescent);
            assert_eq!(base.fields().scan_request.as_ref().unwrap().top_queries, 7);
            let wait = &base.fields().waits[0];
            assert_eq!(wait.category, Some(culprit_model::WaitClass::Rows));
            assert_eq!(crate::activity::native_wait_class(wait.wait_type.as_deref().unwrap()), wait.category);
            assert!(culprit_model::waits::WaitStat::labels_match(&base.fields().waits, &originals.wait_categories));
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
            let mut probe = fixture(Flavor::Mysql, instrumented);
            probe.user = "monitor@%".into();
            let error = Error::new(ErrorCode::PermissionDenied, "native permission denied");
            record_statement_failure(&mut coverage, &mut counters, &error, &probe);
            let outcome =
                coverage.outcomes().into_iter().find(|outcome| outcome.source == sources::STATEMENTS.name).unwrap();
            assert_eq!(outcome.state, SourceState::Unavailable);
            let reason = outcome.reason_text().unwrap();
            assert!(
                reason.ends_with(&format!(" in full needs SELECT ON {privilege}, which this login lacks.")),
                "{reason}"
            );
            let (context, source, points) = counters.into_parts();
            assert_eq!(source.source, crate::reads::native::statements::SOURCE);
            assert_eq!(
                source.error_code,
                Some(if instrumented { ErrorCode::PermissionDenied } else { ErrorCode::Unsupported })
            );
            let right = MissingRight::Named { rights: vec!["SELECT ON performance_schema.*".into()] };
            assert_eq!(source.missing_right, instrumented.then_some(right));
            assert!(source.is_valid() && context.is_none() && points.is_empty());
            let (_, missing, _) = coverage.finish();
            assert!(missing[0].fix.is_none());
            let sql = &missing[0].action.as_ref().unwrap().sql;
            for level in [AdviceDisclosure::Granted, AdviceDisclosure::Redacted] {
                assert_eq!(
                    sql.render(level, PROFILE.dialect(), PROFILE.grammar()).unwrap(),
                    format!("GRANT SELECT ON {privilege} TO 'monitor'@'%';")
                );
            }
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
                let probe = fixture(Flavor::Mysql, instrumented);
                let mut coverage = Coverage::with(vec![Capability::PerformanceSchema], vec![]);
                let mut counters = StatementOutcomeRead::default();
                record_statement_failure(&mut coverage, &mut counters, &original, &probe);
                let outcome =
                    coverage.outcomes().into_iter().find(|outcome| outcome.source == sources::STATEMENTS.name).unwrap();
                assert_eq!(outcome.state, SourceState::Unavailable);
                assert_eq!(outcome.reason_text(), Some(original.message.as_str()));
                let (context, source, points) = counters.into_parts();
                assert_eq!(source.error_code, Some(if instrumented { original.code } else { ErrorCode::Unsupported }));
                let stopped = match &original.detail {
                    Some(ErrorDetail::CollectionStopped(stop)) if instrumented => Some(*stop),
                    _ => None,
                };
                assert_eq!(source.stopped, stopped);
                assert!(source.is_valid() && context.is_none() && points.is_empty());
                let (_, missing, _) = coverage.finish();
                assert!(missing[0].action.is_none());
                assert_eq!(
                    missing[0].fix.as_ref().map(culprit_model::LocalizedText::text),
                    Some("native recovery guidance")
                );
            }
        }
    }

    /// The whole list goes with one row of another database. Whoever reads the report has to see that and why.
    #[test]
    fn a_workload_that_was_lost_to_another_database_is_a_gap_with_its_reason() {
        let foreign = Rec::from_values(vec![("schema_name", Value::from("Shop"))]);
        let refused = crate::scan::statement_outcomes::digest_identity(&foreign, "shop", false).unwrap_err();
        let (mut coverage, mut counters) = (Coverage::default(), StatementOutcomeRead::default());
        record_statement_failure(&mut coverage, &mut counters, &refused, &fixture(Flavor::Mysql, true));
        let outcomes = coverage.outcomes();
        let outcome = outcomes.iter().find(|outcome| outcome.source == sources::STATEMENTS.name).unwrap();
        assert_eq!(outcome.state, SourceState::Unavailable);
        assert_eq!(
            outcome.reason_text(),
            Some(
                "Culprit asked for the statements of shop, and the server also sent one of Shop. So Culprit used none \
                 of them, because their numbers could belong to the other database."
            )
        );
        assert_eq!(counters.into_parts().1.stopped, Some(CollectionStop::InvalidPage));
        let (_, missing, _) = coverage.finish();
        assert!(missing[0].reason.text().contains("sent one of Shop"), "{:?}", missing[0].reason);
    }
}

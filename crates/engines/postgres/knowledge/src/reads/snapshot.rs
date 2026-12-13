//! Source selection, observation and coverage for one PostgreSQL scan. Sessions are
//! borrowed from the driver, which joins the independent groups and confirms shutdown.
use super::{
    catalog::{columns, foreign_keys, indexes, settings, tables},
    native, operations, pressure, signals, sources, timescale,
    workload::{self, CollectedWorkload, WorkloadPlanner},
};
use crate::{
    family::quote_ident_for,
    probe::Probe,
    scan::{PostgresAcquisition, PostgresScan, ScanCatalog, pressure::ScanPressure, statement_io_waits},
    timescale::jobs::acquisition::SettledJobs,
};
use culprit_model::{
    Capability, Coverage, Environment, Result, SnapshotBase, SnapshotBaseFields, UtcInstant,
    catalog::{ColumnInfo, ForeignKey, IndexStat, Setting, StatisticsInfo, TableStat},
    snapshot_options::SnapshotOptions,
};
use culprit_postgres_portable::ID;
use culprit_protocol::text_query::{QueryRead, query_one};
use std::time::Instant;

pub struct Scan<'a> {
    pub connection: &'a str,
    pub environment: Environment,
    pub host: &'a str,
    pub port: u16,
    pub started: Instant,
    pub probe: Probe,
    pub options: &'a SnapshotOptions,
}

pub struct CatalogReads {
    tables: Result<Vec<TableStat>>,
    indexes: Result<Vec<IndexStat>>,
    foreign_keys: Result<Vec<ForeignKey>>,
    columns: Result<Vec<ColumnInfo>>,
}

pub struct ServerReads {
    settings: Result<native::settings::CollectedSettings>,
    pressure: (ScanPressure, Coverage),
    unencrypted_sessions: Option<u64>,
}

pub struct Observations {
    pub workload: Result<Option<CollectedWorkload>>,
    pub schema: Result<CatalogReads>,
    pub server: Result<ServerReads>,
    pub allocations: native::memory::Observation,
}

impl Scan<'_> {
    pub async fn workload(
        &self,
        reader: &mut impl QueryRead,
        planner: &impl WorkloadPlanner,
    ) -> Result<Option<CollectedWorkload>> {
        workload::collect_workload(planner, reader, &self.probe, self.options).await
    }

    pub async fn catalog(&self, reader: &mut impl QueryRead) -> CatalogReads {
        CatalogReads {
            tables: tables(reader, self.probe.version_num).await,
            indexes: indexes(reader, &self.probe).await,
            foreign_keys: foreign_keys(reader).await,
            columns: columns(reader, self.probe.version_num).await,
        }
    }

    pub async fn server(&self, client: &mut impl QueryRead) -> ServerReads {
        let probe = &self.probe;
        let target = culprit_model::DatabaseIdentity::server(ID, &probe.database, self.host, self.port, None);
        let settings = settings(client, self.host, self.port).await;
        let failure = match &settings {
            Ok(settings) => settings.failure.as_ref(),
            Err(error) => Some(error),
        };
        let (pressure, unencrypted_sessions) = if let Some(error) = failure {
            // Keep already-read settings, but never start more source work after failed settlement.
            let mut coverage = Coverage::default();
            coverage.sources_failed(sources::MISC, error);
            ((crate::scan::pressure::ScanPressure::default(), coverage), None)
        } else {
            let pressure = pressure::collect(client, probe, target).await;
            let unencrypted = if probe.privileged && crate::probe::unencrypted_sessions_supported(probe.version_num) {
                query_one(client, crate::probe::unencrypted_sessions_sql(probe.version_num))
                    .await
                    .ok()
                    .flatten()
                    .and_then(|row| row.unsigned_text("unencrypted_sessions").ok().flatten())
                    .and_then(|raw| raw.parse::<u64>().ok())
            } else {
                None
            };
            (pressure, unencrypted)
        };

        ServerReads { settings, pressure, unencrypted_sessions }
    }

    pub async fn allocations(
        &self,
        read: impl std::future::Future<Output = native::memory::Observation>,
    ) -> native::memory::Observation {
        let message = if !self.options.collect_shared_resources {
            culprit_model::message!("provider.shared_resources.not_requested")
        } else if !native::memory::supported(self.probe.version_num) {
            culprit_model::message!("provider.postgres.shared_memory_allocations.unavailable_version")
        } else {
            return read.await;
        };
        let mut coverage = Coverage::default();
        coverage.not_applicable(&sources::SHARED_MEMORY_ALLOCATIONS, message);
        (None, coverage)
    }

    pub async fn finish(
        self,
        primary: &mut impl QueryRead,
        observations: Observations,
        jobs: impl std::future::Future<Output = SettledJobs>,
    ) -> Result<PostgresScan> {
        let Self { probe, connection, environment, host, port, options, started } = self;
        let Observations { workload, schema, server: misc, allocations: shared_resources } = observations;
        if let Err(error) = &workload
            && workload::stops_session(error)
        {
            return Err(error.clone());
        }
        let mut server = probe.server_info();
        // What the sources could read, starting from what the probe found (`culprit_model::Coverage`).
        let mut coverage =
            Coverage::with(std::mem::take(&mut server.capabilities), std::mem::take(&mut server.missing));
        if options.collect_request_memory {
            coverage.request_memory_unavailable_in(probe.owner.label());
        }

        let mut families = Vec::new();
        let mut statement_status = Vec::new();
        let statements_io_ms = workload.as_ref().ok().and_then(Option::as_ref).map_or(0.0, |collected| collected.io_ms);
        let mut workload = match workload {
            Ok(Some(collected)) => {
                coverage.completed(&sources::STATEMENTS, collected.workload.queries.len());
                if let Some(message) = collected.plan_note {
                    coverage.note("plans", message);
                }
                let withheld = collected.plans_withheld.is_some();
                if let Some(e) = collected.plans_withheld {
                    let mut missing = culprit_model::MissingCapability::new(Capability::QueryPlans, e.message_source());
                    if let Some(hint) = e.hint_source() {
                        missing = missing.with_fix(hint);
                    }
                    coverage.lost_capability(missing);
                }
                families = collected.families;
                statement_status = collected.status;
                if !withheld && collected.workload.queries.iter().all(|q| q.plan.is_none()) {
                    coverage.withdraw(Capability::QueryPlans);
                }
                Some(collected.workload)
            }
            Ok(None) => {
                coverage.recorded_message(
                    &sources::STATEMENTS,
                    culprit_model::SourceState::Unavailable,
                    culprit_model::message!("provider.postgres.coverage.statements_unavailable"),
                );
                None
            }
            Err(e) => {
                coverage.source_failed(&sources::STATEMENTS, &e);
                None
            }
        };
        if !probe.privileged && probe.statements_usable() {
            coverage.partial(
                &sources::STATEMENTS,
                culprit_model::message!(
                    "provider.postgres.coverage.statements_hidden",
                    user = quote_ident_for(probe.owner.spec(), &probe.user).unwrap_or_else(|_| "…".to_owned())
                ),
            );
        }

        // Each source through `Coverage::read`: one that fails is a note and its capabilities locked (`sources`).
        let (tables_out, indexes_out, fks_out, columns_out) = match schema {
            Ok(CatalogReads { tables, indexes, foreign_keys: fks, columns: cols }) => (
                coverage.read_rows(&sources::TABLES, tables).unwrap_or_default(),
                coverage.read_rows(&sources::INDEXES, indexes).unwrap_or_default(),
                coverage.read_rows(&sources::FOREIGN_KEYS, fks).unwrap_or_default(),
                coverage.read_rows(&sources::COLUMNS, cols).unwrap_or_default(),
            ),
            // The connection they share failed: every one of them did.
            Err(e) => {
                for source in [&sources::TABLES, &sources::INDEXES, &sources::FOREIGN_KEYS, &sources::COLUMNS] {
                    coverage.source_failed(source, &e);
                }
                Default::default()
            }
        };

        let (mut settings_out, postgres_settings, mut pressure_out, posture_out) = match misc {
            Ok(ServerReads { settings, pressure: (pressure, read), unencrypted_sessions }) => {
                coverage.merge(read);
                match settings {
                    Ok(settings) => {
                        let values = coverage.read_rows(&sources::SETTINGS, Ok(settings.values)).unwrap_or_default();
                        if let Some(error) = &settings.failure {
                            coverage.source_failed(&sources::SETTINGS, error);
                        }
                        (values, Some(Box::new(settings.read)), Some(pressure), unencrypted_sessions)
                    }
                    Err(error) => {
                        coverage.source_failed(&sources::SETTINGS, &error);
                        (Vec::new(), None, Some(pressure), unencrypted_sessions)
                    }
                }
            }
            Err(e) => {
                coverage.sources_failed(sources::MISC, &e);
                (Vec::new(), None, None, None)
            }
        };
        let (resource_counters, resource_coverage) = shared_resources;
        coverage.merge(resource_coverage);
        if let Some(counters) = resource_counters {
            pressure_out.get_or_insert_with(Default::default).native.resource_counters = Some(counters);
        }
        settings_out.extend(statement_status);
        // A standby's usage counters are its own reads, next to the primary's statement history: say what it is, and the
        // engine sets its usage counters aside.
        if probe.standby {
            settings_out.push(Setting {
                name: culprit_model::catalog::REPLICA_SETTING.into(),
                value: "standby".into(),
                default_value: None,
                scope: "server".into(),
            });
        }
        // Per-statement native I/O may accumulate across workers. It neither partitions elapsed time nor measures CPU.
        let waits_out = statement_io_waits(statements_io_ms);

        if waits_out.is_empty() {
            coverage.withdraw(Capability::WaitStats);
        } else {
            coverage.delivered(Capability::WaitStats);
        }
        let (have, missing, mut notes, mut sources) = coverage.into_parts();
        server.capabilities = have;
        server.missing = missing;

        let statistics = tables_out
            .iter()
            .map(|t| StatisticsInfo {
                schema: t.schema.clone(),
                table: t.name.clone(),
                name: t.name.clone(),
                last_updated: t.last_analyze.clone(),
                rows: t.rows,
                rows_sampled: None,
                modifications: t.modifications_since_analyze,
                auto_created: false,
            })
            .collect();

        let mut catalog = ScanCatalog {
            tables: tables_out,
            indexes: indexes_out,
            columns: columns_out,
            foreign_keys: fks_out,
            statistics,
            ..Default::default()
        };
        let (mut operational, operations_coverage) =
            operations::collect(primary, probe.version_num, &server.database).await;
        operations_coverage.apply_to(&mut server, &mut notes, &mut sources);
        let signal_coverage =
            signals::collect(primary, &probe, &mut catalog, &mut workload, &mut settings_out, &mut pressure_out).await;
        signal_coverage.apply_to(&mut server, &mut notes, &mut sources);
        let timescale_coverage =
            timescale::collect(primary, &probe, &mut catalog, &mut operational, &mut workload).await;
        timescale_coverage.apply_to(&mut server, &mut notes, &mut sources);
        let jobs = if options.collect_native_failures { Some(jobs.await) } else { None };
        let identity = culprit_model::DatabaseIdentity::server(ID, &server.database, host, port, None);
        let (pressure, native_pressure) =
            pressure_out.map_or((None, None), |pressure| (Some(pressure.base), Some(pressure.native)));
        let base = SnapshotBase::assemble(
            SnapshotBaseFields {
                id: probe.now.replace(['-', ':'], ""),
                connection: connection.into(),
                environment,
                taken_at: UtcInstant::parse(&probe.now)?,
                duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                server,
                identity: Some(identity),
                runtime_populations: None,
                workload: None,
                query_families: families,
                tables: catalog.tables,
                indexes: catalog.indexes,
                columns: catalog.columns,
                foreign_keys: catalog.foreign_keys,
                missing_indexes: Vec::new(),
                statistics: catalog.statistics,
                constraints: catalog.constraints,
                histograms: None,
                settings: settings_out,
                waits: waits_out,
                resources: Vec::new(),
                pressure,
                deadlocks: None,
                evictions_before: None,
                sizes_before: None,
                scan_request: None,
                notes,
                sources,
            },
            Coverage::default(),
        )?;
        let input = PostgresAcquisition::new(base, catalog.hypertables, postgres_settings, operational)?;
        Ok(PostgresScan { input, workload, pressure: native_pressure, unencrypted_sessions: posture_out, jobs })
    }
}

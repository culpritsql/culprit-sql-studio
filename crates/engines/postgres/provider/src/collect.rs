//! Snapshot orchestration: collect independent sources concurrently and account for their coverage once.
use crate::{
    catalog::{columns, foreign_keys, indexes, settings, tables},
    connect::{COLLECTOR, Connector},
    probe::probe,
    read::{ApplicationReadScope, ReadSession},
    rows::quote_ident_for,
    sources,
    workload::collect_workload,
};
use culprit_core::coverage::CoverageExt as _;
use culprit_core::engine_ids;
use culprit_core::{
    Capability, Coverage, Environment, PostgresScanBindings, Result, SnapshotAcquisition, SnapshotOptions,
    StatisticsInfo,
};
use culprit_model::{SnapshotBase, SnapshotBaseFields, UtcInstant, catalog::Setting};
use culprit_postgres_knowledge::scan::{PostgresAcquisition, ScanCatalog, statement_io_waits};
use std::time::Instant;

/// Collect a full snapshot. Each collector that fails becomes a note; only an unreachable server is an error.
pub async fn snapshot(
    connector: &Connector,
    environment: Environment,
    connection: &str,
    options: &SnapshotOptions,
    freshness: &crate::jobs::FreshnessObjectives,
) -> Result<SnapshotAcquisition> {
    let started = Instant::now();
    let scope = ApplicationReadScope::new();
    let mut primary = ReadSession::application(connector.clone(), COLLECTOR, scope.clone());
    let probe = match probe(&mut primary, &connector.host, connector.owner()).await {
        Ok(probe) => probe,
        Err(error) => return primary.finish(Err(error)).await,
    };

    let (workload, schema, misc, shared_resources) = tokio::join!(
        collect_workload(&mut primary, &probe, options),
        async {
            let mut client = ReadSession::application(connector.clone(), COLLECTOR, scope.clone());
            let result = Ok::<_, culprit_core::Error>((
                tables(&mut client, probe.version_num).await,
                indexes(&mut client, &probe).await,
                foreign_keys(&mut client).await,
                columns(&mut client, probe.version_num).await,
            ));
            client.finish(result).await
        },
        async {
            let mut client = ReadSession::application(connector.clone(), COLLECTOR, scope.clone());
            let target = culprit_core::DatabaseIdentity::server(
                engine_ids::POSTGRES,
                &probe.database,
                &connector.host,
                connector.port,
                None,
            );
            let settings = settings(&mut client, &connector.host, connector.port).await;
            let failure = match &settings {
                Ok(settings) => settings.failure.as_ref(),
                Err(error) => Some(error),
            };
            let (pressure, unencrypted_sessions) = if let Some(error) = failure {
                // Keep already-read settings, but never start more source work after failed settlement.
                let mut coverage = Coverage::default();
                coverage.sources_failed(sources::MISC, error);
                ((culprit_core::Pressure::default(), coverage), None)
            } else {
                let pressure = crate::pressure::collect(&mut client, &probe, target).await;
                let unencrypted = if probe.privileged && probe.version_num >= 90_500 {
                    crate::read::query_one(&mut client, unencrypted_sessions_sql(probe.version_num))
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
            let result = Ok::<_, culprit_core::Error>((settings, pressure, unencrypted_sessions));
            client.finish(result).await
        },
        async {
            if options.collect_shared_resources {
                crate::memory::collect(connector, probe.version_num, scope.clone()).await
            } else {
                let mut coverage = Coverage::default();
                coverage.not_applicable(
                    &sources::SHARED_MEMORY_ALLOCATIONS,
                    culprit_core::message!("provider.shared_resources.not_requested"),
                );
                (None, coverage)
            }
        },
    );

    let mut server = probe.server_info();
    // What the sources could read, starting from what the probe found (`culprit_core::Coverage`).
    let mut coverage = Coverage::with(std::mem::take(&mut server.capabilities), std::mem::take(&mut server.missing));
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
                let mut missing = culprit_core::MissingCapability::new(Capability::QueryPlans, e.message_source());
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
                culprit_core::SourceState::Unavailable,
                culprit_core::message!("provider.postgres.coverage.statements_unavailable"),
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
            culprit_core::message!(
                "provider.postgres.coverage.statements_hidden",
                user = quote_ident_for(probe.owner.spec(), &probe.user)
            ),
        );
    }

    // Each source through `Coverage::read`: one that fails is a note and its capabilities locked (`sources`).
    let (tables_out, indexes_out, fks_out, columns_out) = match schema {
        Ok((tables, indexes, fks, cols)) => (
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
        Ok((settings, (pressure, read), unencrypted_sessions)) => {
            coverage.merge(read);
            let posture = unencrypted_sessions.map(|count| {
                Box::new(culprit_core::PostureSnapshot { unencrypted_sessions: Some(count), ..Default::default() })
            });
            match settings {
                Ok(settings) => {
                    let values = coverage.read_rows(&sources::SETTINGS, Ok(settings.values)).unwrap_or_default();
                    if let Some(error) = &settings.failure {
                        coverage.source_failed(&sources::SETTINGS, error);
                    }
                    (values, Some(Box::new(settings.read)), Some(pressure), posture)
                }
                Err(error) => {
                    coverage.source_failed(&sources::SETTINGS, &error);
                    (Vec::new(), None, Some(pressure), posture)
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
            name: culprit_core::REPLICA_SETTING.into(),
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
        crate::operations::collect(&mut primary, probe.version_num, &server.database).await;
    operations_coverage.apply_to(&mut server, &mut notes, &mut sources);
    let signal_coverage = crate::signals::collect(
        &mut primary,
        &probe,
        &mut catalog,
        &mut workload,
        &mut settings_out,
        &mut pressure_out,
    )
    .await;
    signal_coverage.apply_to(&mut server, &mut notes, &mut sources);
    let timescale_coverage =
        crate::timescale::collect(&mut primary, &probe, &mut catalog, &mut operational, &mut workload).await;
    timescale_coverage.apply_to(&mut server, &mut notes, &mut sources);
    let jobs = if options.collect_native_failures {
        let (jobs, job_coverage) = crate::jobs::collect(connector, scope.clone(), freshness).await;
        job_coverage.apply_to(&mut server, &mut notes, &mut sources);
        jobs
    } else {
        None
    };
    let identity = culprit_core::DatabaseIdentity::server(
        engine_ids::POSTGRES,
        &server.database,
        &connector.host,
        connector.port,
        None,
    );
    let (pressure, native_pressure) =
        pressure_out.map_or((None, None), |pressure| (Some(pressure.base), Some(pressure.native)));
    let input = (|| {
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
        SnapshotAcquisition::from_postgres(
            input,
            PostgresScanBindings { workload, pressure: native_pressure, posture: posture_out, jobs },
            options,
        )
    })();
    primary.finish(input).await
}

pub(crate) fn unencrypted_sessions_sql(version_num: u32) -> &'static str {
    if version_num >= 120_000 {
        "SELECT COUNT(*)::bigint AS unencrypted_sessions \
           FROM pg_catalog.pg_stat_activity AS a \
           JOIN pg_catalog.pg_stat_ssl AS s ON s.pid = a.pid \
           LEFT JOIN pg_catalog.pg_stat_gssapi AS g ON g.pid = a.pid \
          WHERE a.datname = pg_catalog.current_database() \
            AND a.backend_type = 'client backend' \
            AND a.pid <> pg_catalog.pg_backend_pid() \
            AND a.client_addr IS NOT NULL \
            AND s.ssl IS FALSE \
            AND COALESCE(g.encrypted, FALSE) IS FALSE"
    } else {
        "SELECT COUNT(*)::bigint AS unencrypted_sessions \
           FROM pg_catalog.pg_stat_activity AS a \
           JOIN pg_catalog.pg_stat_ssl AS s ON s.pid = a.pid \
          WHERE a.datname = pg_catalog.current_database() \
            AND a.backend_type = 'client backend' \
            AND a.pid <> pg_catalog.pg_backend_pid() \
            AND a.client_addr IS NOT NULL \
            AND s.ssl IS FALSE"
    }
}

#[cfg(test)]
mod tests {
    use super::unencrypted_sessions_sql;

    #[test]
    fn unencrypted_session_census_excludes_gssapi_encrypted_backends_from_pg12_onward() {
        let pg11 = unencrypted_sessions_sql(110_019);
        assert!(pg11.contains("pg_stat_ssl"));
        assert!(!pg11.contains("pg_stat_gssapi"));

        let pg16 = unencrypted_sessions_sql(160_004);
        assert!(pg16.contains("LEFT JOIN pg_catalog.pg_stat_gssapi AS g ON g.pid = a.pid"));
        assert!(pg16.contains("COALESCE(g.encrypted, FALSE) IS FALSE"));
    }
}

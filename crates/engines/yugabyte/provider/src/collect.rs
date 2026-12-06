use crate::{YugabyteProvider, catalog, probe, sources, workload};
use culprit_core::engine_ids;
use culprit_core::{Capability, Coverage, SnapshotAcquisition, SnapshotOptions, StatisticsInfo};
use culprit_model::{SnapshotBase, SnapshotBaseFields, UtcInstant, resources::Pressure};
use culprit_pgwire_host::{COLLECTOR, ReadSession};
use culprit_yugabyte_knowledge::scan::{ScanFacts, YugabyteAcquisition};
use std::time::Instant;

pub(crate) async fn snapshot(
    provider: &YugabyteProvider,
    name: &str,
    options: &SnapshotOptions,
) -> culprit_core::Result<SnapshotAcquisition> {
    let mut session = crate::read::application(provider.connector.clone(), std::time::Duration::ZERO);
    let result = observe(provider, name, options, &mut session).await;
    session.finish(result).await
}
async fn observe(
    provider: &YugabyteProvider,
    name: &str,
    options: &SnapshotOptions,
    session: &mut ReadSession,
) -> culprit_core::Result<SnapshotAcquisition> {
    let started = Instant::now();
    let probe = probe::read_from(session).await?;
    let profile = session.owner().spec();
    let mut coverage = Coverage::default();
    if options.collect_shared_resources {
        coverage.shared_resource_details_unavailable_in(session.owner().label());
    }
    if options.collect_request_memory {
        coverage.request_memory_unavailable_in(session.owner().label());
    }
    let mut tables = coverage.read_rows(&sources::TABLES, catalog::tables(session).await).unwrap_or_default();
    let mut indexes = coverage.read_rows(&sources::INDEXES, catalog::indexes(session).await).unwrap_or_default();
    let columns = coverage.read_rows(&sources::COLUMNS, catalog::columns(session, &probe).await).unwrap_or_default();
    let foreign_keys =
        coverage.read_rows(&sources::FOREIGN_KEYS, catalog::foreign_keys(session, &probe).await).unwrap_or_default();
    let settings = coverage
        .read_rows(&sources::SETTINGS, catalog::settings(session, probe.node.as_deref()).await)
        .unwrap_or_default();
    let constraints = catalog::constraints(session, probe.compatibility).await;
    let truncated = constraints.as_ref().is_ok_and(|(_, truncated)| *truncated);
    let constraints = coverage.read_rows(&sources::CONSTRAINTS, constraints.map(|(rows, _)| rows)).unwrap_or_default();
    if truncated {
        coverage
            .partial(&sources::CONSTRAINTS, culprit_core::message!("provider.yugabyte.coverage.constraints_truncated"));
    }
    let mut workload = workload::read(session, &probe, options.top_queries, &mut coverage, profile).await;
    let storage = catalog::details(session, &mut tables, &mut indexes, &mut coverage).await;
    let (index_population, uptime_hours) = crate::index_usage::read(session, &probe, &mut indexes, &mut coverage).await;
    let node_resources = crate::resources::collect(session, &mut coverage).await;
    let activity = crate::ash::collect(session, &probe, options, &mut coverage).await;
    let terminations = crate::terminations::collect(session, &probe, options, &mut coverage).await;
    let statistics = tables
        .iter()
        .map(|t| StatisticsInfo {
            schema: t.schema.clone(),
            table: t.name.clone(),
            name: t.name.clone(),
            last_updated: None,
            rows: t.rows,
            rows_sampled: None,
            modifications: None,
            auto_created: false,
        })
        .collect();
    if let Some(workload) = &mut workload {
        capture_plans(provider, session, &probe, workload, options.plans, &mut coverage).await;
    }
    coverage.note("DocDB measurements", culprit_core::message!("provider.yugabyte.coverage.docdb_measurements"));
    let server = probe.server();
    let mut identity = culprit_core::DatabaseIdentity::server(
        engine_ids::YUGABYTE,
        &server.database,
        &provider.connector.host,
        provider.connector.port,
        None,
    );
    identity.incarnation = Some(probe.oid.to_string());
    let base = SnapshotBase::assemble(
        SnapshotBaseFields {
            id: probe.now.replace(['-', ':'], ""),
            connection: name.into(),
            environment: provider.environment,
            taken_at: UtcInstant::parse(&probe.now)?,
            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
            server,
            identity: Some(identity),
            runtime_populations: None,
            workload: None,
            query_families: Vec::new(),
            tables,
            indexes,
            columns,
            foreign_keys,
            missing_indexes: Vec::new(),
            statistics,
            constraints,
            histograms: None,
            settings,
            waits: Vec::new(),
            resources: Vec::new(),
            pressure: uptime_hours.map(|hours| Pressure { uptime_hours: Some(hours), ..Default::default() }),
            deadlocks: None,
            evictions_before: None,
            sizes_before: None,
            scan_request: None,
            notes: Vec::new(),
            sources: Vec::new(),
        },
        coverage,
    )?;
    let input = YugabyteAcquisition::new(
        base,
        ScanFacts { storage, index_population, node_resources, activity, terminations },
    )?;
    SnapshotAcquisition::from_yugabyte(input, workload, options)
}

pub(crate) async fn capture_plans(
    provider: &YugabyteProvider,
    session: &mut impl culprit_pgwire_host::NoticeRead,
    probe: &probe::Probe,
    workload: &mut culprit_core::Workload,
    requested: u32,
    coverage: &mut Coverage,
) {
    use crate::trust::own_ysql_text_from;
    use culprit_pgwire_host::elevated_read;
    use tokio::time::{Instant, timeout_at};
    if workload.queries.is_empty() {
        return;
    }
    // One budget for the phase, including ownership checks and connection setup, rather than 1,000 timeouts.
    let deadline = Instant::now() + COLLECTOR.statement_timeout;
    if timeout_at(deadline, crate::history::collect(session, probe, workload, coverage)).await.is_err() {
        coverage.partial(
            &culprit_yugabyte_knowledge::DocdbRead::PlanHistory.source(),
            culprit_core::message!("provider.yugabyte.coverage.plan_history_deadline"),
        );
        return;
    }
    if requested == 0 {
        return;
    }
    let mut retained = culprit_core::limits::ResultBudget::new(requested.min(1000) as usize * 2);
    if timeout_at(
        deadline,
        crate::history::capture(session, probe, workload, requested.min(1000) as usize, &mut retained, coverage),
    )
    .await
    .is_err()
    {
        coverage.partial(
            &culprit_yugabyte_knowledge::DocdbRead::PlanHistory.source(),
            culprit_core::message!("provider.yugabyte.coverage.plan_capture_deadline"),
        );
    }
    let elevated = match timeout_at(deadline, elevated_read(session)).await {
        Ok(Ok(value)) => Some(value),
        _ => {
            coverage.note("YSQL plans", culprit_core::message!("provider.yugabyte.coverage.plan_permissions"));
            None
        }
    };
    let mut failed = false;
    let mut foreign = false;
    for q in workload.queries.iter_mut().take(requested.min(1000) as usize) {
        if retained.truncated() {
            break;
        }
        let capture = async {
            let text = if elevated.ok_or_else(crate::trust::not_its_own)? {
                own_ysql_text_from(session, &q.id, probe.cluster, provider.connector.owner().spec())
                    .await?
                    .ok_or_else(crate::trust::not_its_own)?
            } else {
                q.text.clone()
            };
            provider
                .explain_ysql(&text, culprit_core::ExplainMode::Estimated)
                .await
                .and_then(culprit_core::facts::yugabyte::bind_plan)
        };
        match timeout_at(deadline, capture).await {
            Ok(Ok(plan)) => {
                let bytes = plan
                    .raw
                    .as_deref()
                    .map_or(0, str::len)
                    .saturating_add(plan.statement.as_deref().map_or(0, str::len));
                if !retained.retain(bytes) {
                    coverage.note("YSQL plans", culprit_core::message!("provider.yugabyte.coverage.plans_budget"));
                    break;
                }
                q.plan = Some(plan);
            }
            Ok(Err(error)) => {
                foreign |= error.code == culprit_core::ErrorCode::PermissionDenied;
                failed = true;
            }
            Err(_) => {
                coverage.note("YSQL plans", culprit_core::message!("provider.yugabyte.coverage.plans_deadline"));
                break;
            }
        }
    }
    if failed {
        coverage.note("YSQL plans", culprit_core::message!("provider.yugabyte.coverage.plans_failed"));
    }
    if foreign {
        coverage.note("YSQL plans", culprit_core::message!("provider.yugabyte.coverage.plans_foreign"));
    }
    if workload
        .queries
        .iter()
        .any(|q| q.plan.is_some() || q.plan_history.as_ref().is_some_and(|h| h.captured_plan.is_some()))
    {
        coverage.delivered(Capability::Showplan);
        coverage.delivered(Capability::QueryPlans);
    }
}

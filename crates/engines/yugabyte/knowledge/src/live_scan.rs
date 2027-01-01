//! The reads of a scan that a person starts. They share one session and keep nothing for a schedule.
use crate::{
    paged_capture::PageRead,
    plan_capture::YugabytePlan,
    reads::{
        OwnRow, READS, ash,
        catalog::{self, FirstRows},
        history, index_usage, one_node, probe, resources, terminations, trust, workload,
    },
    scan::{ScanFacts, YugabyteAcquisition, YugabyteWorkload},
    scan_sources as sources,
};
use culprit_model::{
    Capability, Coverage, Engine, Environment, Result, SnapshotBase, SnapshotBaseFields, StateSourceCoverage,
    UtcInstant, catalog::StatisticsInfo, snapshot_options::SnapshotOptions,
};
use culprit_protocol::text_query::NoticeRead;
use std::{
    future::Future,
    time::{Duration, Instant},
};

mod checked_rows;

const MAX_PLANS: u32 = 1000;

pub struct Target<'a> {
    pub owner: Engine,
    pub host: &'a str,
    pub port: u16,
    pub environment: Environment,
}

pub trait ScanDriver: Sync {
    type Elapsed: Send;
    fn target(&self) -> Target<'_>;
    fn plan_deadline(&self) -> Instant;
    fn deadline_in(&self, time: Duration) -> Instant;
    fn estimate(&self, sql: &str) -> impl Future<Output = Result<YugabytePlan>> + Send;
    fn until<T: Send>(
        &self,
        deadline: Instant,
        work: impl Future<Output = T> + Send,
    ) -> impl Future<Output = std::result::Result<T, Self::Elapsed>> + Send;

    fn observe_substep<T: Send>(
        &self,
        work: impl Future<Output = Result<T>> + Send,
    ) -> impl Future<Output = Result<T>> + Send;

    /// Every row of a list that only YugabyteDB has, asked in this session, and how the list ended.
    fn read_list(
        &self,
        session: &mut impl NoticeRead,
        list: PageRead,
    ) -> impl Future<Output = Result<(Vec<OwnRow>, StateSourceCoverage)>> + Send;
}

#[cfg(test)]
pub(crate) fn fixture_owner() -> Engine {
    let owner = &culprit_yugabyte_portable::ID;
    culprit_model::Roster::new([&culprit_yugabyte_portable::PROFILE], &[owner]).unwrap().require(owner).unwrap()
}

pub async fn observe(
    driver: &impl ScanDriver,
    name: &str,
    options: &SnapshotOptions,
    session: &mut impl NoticeRead,
) -> culprit_model::Result<YugabyteAcquisition> {
    let started = Instant::now();
    let probe = probe::read_from(session).await?;
    let session = &mut one_node::OneNode::new(session, &probe);
    let target = driver.target();
    let profile = target.owner.spec();
    let mut coverage = Coverage::default();
    if options.collect_shared_resources {
        coverage.shared_resource_details_unavailable_in(target.owner.label());
    }
    if options.collect_request_memory {
        coverage.request_memory_unavailable_in(target.owner.label());
    }
    let mut tables = FirstRows::told(catalog::tables(session).await, &sources::TABLES, &mut coverage);
    let mut indexes = FirstRows::told(catalog::indexes(session).await, &sources::INDEXES, &mut coverage);
    let columns = coverage.read_bounded(&sources::COLUMNS, catalog::columns(session, &probe).await).unwrap_or_default();
    let foreign_keys =
        coverage.read_bounded(&sources::FOREIGN_KEYS, catalog::foreign_keys(session, &probe).await).unwrap_or_default();
    let settings = coverage
        .read_rows(&sources::SETTINGS, catalog::settings(session, probe.node.as_deref()).await)
        .unwrap_or_default();
    let constraints = catalog::constraints(session, probe.compatibility).await;
    let constraints = coverage.read_bounded(&sources::CONSTRAINTS, constraints).unwrap_or_default();
    let mut workload = workload::read(session, &probe, options.top_queries, &mut coverage, profile).await;
    let storage = catalog::details(session, &mut tables, &mut indexes, &mut coverage).await;
    let (index_population, counted_from) =
        index_usage::read(session, &probe, &tables, &mut indexes, &mut coverage).await;
    tables.iter_mut().for_each(|table| table.counted_from.clone_from(&counted_from));
    session.before_deadline().await;
    let node_resources = resources::collect(driver, session, &mut coverage).await;
    session.before_deadline().await;
    let activity = ash::collect(driver, session, &probe, options, &mut coverage).await;
    session.before_deadline().await;
    let terminations = terminations::collect(driver, session, &probe, options, &mut coverage).await;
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
        capture_plans(driver, session, &probe, workload, options.plans, &mut coverage).await;
    }
    let lists = READS.iter().filter_map(|read| Some((read.in_pages()?, read.checked?))).collect();
    let checked = Box::pin(checked_rows::read(driver, session, lists, &mut coverage)).await;
    coverage.note("DocDB measurements", culprit_model::message!("provider.yugabyte.coverage.docdb_measurements"));
    let server = probe::server(&probe);
    let identity = culprit_model::DatabaseIdentity::server(
        culprit_yugabyte_portable::ID,
        &server.database,
        target.host,
        target.port,
        None,
    );
    let base = SnapshotBase::assemble(
        SnapshotBaseFields {
            id: probe.now.replace(['-', ':'], ""),
            connection: name.into(),
            environment: target.environment,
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
            pressure: None,
            deadlocks: None,
            evictions_before: None,
            sizes_before: None,
            scan_request: None,
            notes: Vec::new(),
            sources: Vec::new(),
            closed: Vec::new(),
        },
        coverage,
    )?;
    YugabyteAcquisition::new(
        base,
        ScanFacts { workload, storage, index_population, node_resources, activity, terminations, checked },
    )
}

pub async fn capture_plans(
    driver: &impl ScanDriver,
    session: &mut impl NoticeRead,
    probe: &probe::Probe,
    workload: &mut YugabyteWorkload,
    requested: u32,
    coverage: &mut Coverage,
) {
    use trust::own_ysql_text_from;
    if workload.queries.is_empty() {
        return;
    }
    session.before_deadline().await;
    // One budget for the phase, including ownership checks and connection setup, rather than 1,000 timeouts.
    let deadline = driver.plan_deadline();
    if driver.until(deadline, history::collect(session, probe, workload, coverage)).await.is_err() {
        coverage.partial(
            &crate::DocdbRead::PlanHistory.source(),
            culprit_model::message!("provider.yugabyte.coverage.plan_history_deadline"),
        );
        return;
    }
    if requested == 0 {
        return;
    }
    let count = requested.min(MAX_PLANS) as usize;
    let mut retained = culprit_model::limits::ResultBudget::new(count * 2);
    session.before_deadline().await;
    if driver.until(deadline, history::capture(session, probe, workload, count, &mut retained, coverage)).await.is_err()
    {
        coverage.partial(
            &crate::DocdbRead::PlanHistory.source(),
            culprit_model::message!("provider.yugabyte.coverage.plan_capture_deadline"),
        );
    }
    session.before_deadline().await;
    // Without this answer nobody knows whose statements the login may plan, so none is planned.
    let elevated = match driver.until(deadline, crate::family::session::elevated(session)).await {
        Ok(Ok(value)) => Some(value),
        Ok(Err(error)) => {
            coverage.note("YSQL plans", culprit_model::message!("provider.yugabyte.coverage.plan_permissions"));
            coverage.note("YSQL plans", error.message_source());
            None
        }
        Err(_) => {
            coverage.note("YSQL plans", culprit_model::message!("provider.yugabyte.coverage.plans_deadline"));
            None
        }
    };
    let planned = if elevated.is_some() { count } else { 0 };
    let mut failed = false;
    let mut foreign = false;
    for q in workload.queries.iter_mut().take(planned) {
        if retained.truncated() {
            break;
        }
        session.before_deadline().await;
        let capture = async {
            let text = if elevated != Some(false) {
                own_ysql_text_from(session, &q.id, probe.cluster, driver.target().owner.spec())
                    .await?
                    .ok_or_else(trust::not_its_own)?
            } else {
                q.text.clone()
            };
            driver.estimate(&text).await
        };
        match driver.until(deadline, capture).await {
            Ok(Ok(plan)) => {
                let bytes = plan
                    .raw
                    .as_deref()
                    .map_or(0, str::len)
                    .saturating_add(plan.statement.as_deref().map_or(0, str::len));
                if !retained.retain(bytes) {
                    coverage.note("YSQL plans", culprit_model::message!("provider.yugabyte.coverage.plans_budget"));
                    break;
                }
                q.plan = Some(plan);
            }
            Ok(Err(error)) => {
                foreign |= error.code == culprit_model::ErrorCode::PermissionDenied;
                failed = true;
            }
            Err(_) => {
                coverage.note("YSQL plans", culprit_model::message!("provider.yugabyte.coverage.plans_deadline"));
                break;
            }
        }
    }
    if failed {
        coverage.note("YSQL plans", culprit_model::message!("provider.yugabyte.coverage.plans_failed"));
    }
    if foreign {
        coverage.note("YSQL plans", culprit_model::message!("provider.yugabyte.coverage.plans_foreign"));
    }
    if workload
        .queries
        .iter()
        .any(|q| q.plan.is_some() || q.plan_history.as_ref().is_some_and(|h| h.captured_plan.is_some()))
    {
        coverage.delivered(Capability::EstimatedPlans);
        coverage.delivered(Capability::QueryPlans);
    }
}

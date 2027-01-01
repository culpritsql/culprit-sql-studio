//! One database-scoped observation bounded by the identity of the held session.
use super::{
    ActivityMinutes, DISK_TIMINGS, DeclaredRead, Effort, Identity, LogTimeline, RecipeKind, SavedRead, ScanSession,
    Session, Window, WorkloadLog,
    declaration::{Asked, Turn},
    instant,
    query_families::QueryFamilies,
    shown,
};
use crate::evidence::{
    ClickHouseAcquisition, ClickHouseActivityMinute, ClickHouseNodePressure, ClickHouseObservation, ClickhouseFact,
};
use culprit_model::{
    Coverage, Result, UtcInstant, message,
    snapshot::{SnapshotBase, SnapshotBaseFields},
    snapshot_options::SnapshotOptions,
};
use culprit_protocol::saved_scan::ObservedFact;
use std::time::{Duration, Instant};

/// The reads whose rows a check looks at get so long together. Nothing else needs them, so the scan never waits longer.
const CHECKED_READS: Duration = Duration::from_secs(10);

/// The health of the server and of its tables. The workload of the scan has the statements already, and only an
/// investigation explains a trouble. An approval is for a collector, which asks again and again. A person asks once.
pub(super) fn reads_of_a_scan() -> impl Iterator<Item = &'static SavedRead> {
    let is_in_the_workload = |saved: &SavedRead| saved.read.source.name == QueryFamilies::READ.source.name;
    RecipeKind::Operational.declared().filter(move |saved| saved.turn != Turn::Last && !is_in_the_workload(saved))
}

/// What a scan has from one read. Whatever is wrong with the answer costs only this source.
pub(super) async fn rows_of(
    saved: &SavedRead,
    session: &impl Session,
    asked: &Asked<'_>,
    effort: &mut Effort,
    coverage: &mut Coverage,
) -> Vec<ObservedFact<ClickhouseFact>> {
    let (read, source) = (&saved.read, &saved.read.source);
    let answer = saved.ask(session, asked, &(saved.asks)(asked), read.row_limit, effort).await;
    let rows = answer.and_then(|answer| {
        let Some(answer) = answer else { return Ok(vec![]) };
        let capture = answer.map_err(|stop| stop.error())?;
        let (state, count) = (capture.coverage(read), capture.rows.len());
        let rows = capture.rows.into_iter().map(|row| row.in_a_scan(saved.checked)).collect::<Result<_>>()?;
        coverage.captured(source, &state, count)?;
        Ok(rows)
    });
    rows.unwrap_or_else(|error| {
        coverage.source_failed(source, &error);
        vec![]
    })
}

pub async fn acquire(
    client: &impl ScanSession,
    host: &str,
    port: u16,
    environment: culprit_model::Environment,
    connection: &str,
    options: &SnapshotOptions,
) -> Result<ClickHouseAcquisition> {
    options.require_default_workload_population()?;
    let started = Instant::now();
    let owner = Identity::read(client).await?;
    let taken = owner.clock()?;
    let window = Window::ending(taken, options.window_in_minutes())?;
    let mut coverage = Coverage::default();
    let mut effort = Effort::of(u32::MAX);
    let (tables, columns) = super::catalog::read(client, &owner, &mut coverage).await;
    culprit_protocol::confirm_shutdown(client.shutdown(), Ok(()))?;
    let workload_read = WorkloadLog::READ;
    let mut workload = coverage.read(
        &workload_read.source,
        WorkloadLog::capture(client, &owner, &window, options.top_queries, &mut effort).await,
    );
    if let Some((data, read)) = &mut workload {
        coverage.read(&LogTimeline::READ.source, LogTimeline::attach(client, &owner, read, &mut data.workload).await);
        if let Some(unread) = read.unread_of(&window) {
            coverage.partial(&workload_read.source, unread.message(workload_read.source.name));
        }
        for &capability in workload_read.source.delivers {
            coverage.delivered(capability);
        }
    }
    coverage.note(workload_read.source.name, message!("provider.clickhouse.scope"));
    let mut observed = Vec::new();
    let limited = client.within(CHECKED_READS);
    // They come last, so their time runs only while the server works on them.
    let (checked, others): (Vec<&SavedRead>, Vec<&SavedRead>) =
        reads_of_a_scan().partition(|saved| saved.checked.is_some());
    let asked = Asked::about(&owner, &window, client.endpoint_labels());
    for saved in others.into_iter().chain(checked) {
        let session = if saved.checked.is_some() { &limited } else { client };
        observed.extend(rows_of(saved, session, &asked, &mut effort, &mut coverage).await);
        culprit_protocol::confirm_shutdown(client.shutdown(), Ok(()))?;
    }
    coverage.known_as(&ActivityMinutes::READ.source, &DISK_TIMINGS);
    let points = || observed.iter().filter_map(|row| row.fact.observation());
    let pressure = ClickHouseActivityMinute::disk_reads(points().filter_map(ClickHouseObservation::activity))?;
    let troubles = ClickHouseNodePressure::latest(points(), taken.timestamp(), owner.uptime_s);
    observed.extend(troubles.into_iter().map(|trouble| trouble.in_a_scan(None)).collect::<Result<Vec<_>>>()?);
    let sees_tables = shown::held(client, &owner, shown::SHOW_TABLES).await;
    let sees_columns = shown::held(client, &owner, shown::SHOW_COLUMNS).await;
    culprit_protocol::confirm_shutdown(client.shutdown(), Ok(()))?;
    let coverage = coverage.seen_with(|right| if right == shown::SHOW_COLUMNS { sees_columns } else { sees_tables });
    let target = owner.target(host, port);
    if Identity::read(client).await?.target(host, port) != target {
        return Err(culprit_protocol::CollectionStop::SourceChanged.error());
    }

    let taken_at = instant(taken);
    let base = SnapshotBase::assemble(
        SnapshotBaseFields {
            id: taken_at.replace(['-', ':'], ""),
            taken_at: UtcInstant::parse(&taken_at)?,
            connection: connection.into(),
            environment,
            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
            server: owner.server(),
            identity: Some(target),
            scan_request: Some(options.summary()),
            workload: None,
            tables,
            columns,
            runtime_populations: None,
            query_families: vec![],
            indexes: vec![],
            foreign_keys: vec![],
            missing_indexes: vec![],
            statistics: vec![],
            constraints: vec![],
            histograms: None,
            settings: vec![],
            waits: vec![],
            resources: vec![],
            pressure,
            deadlocks: None,
            evictions_before: None,
            sizes_before: None,
            notes: vec![],
            sources: vec![],
            closed: vec![],
        },
        coverage,
    )?;
    ClickHouseAcquisition::new(base, workload.map(|(workload, _)| workload), observed)
}

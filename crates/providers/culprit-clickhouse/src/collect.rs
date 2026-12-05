use crate::{ClickHouseProvider as Provider, identity};
use culprit_clickhouse_knowledge::{
    evidence::ClickHouseNodePressure,
    reads::{DeclaredRead, LogTimeline, Window, WorkloadLog, instant, scan_health_reads},
};
use culprit_core::{
    Capability, Coverage, Result, Snapshot, SnapshotDraft, SnapshotNative, SnapshotOptions, facts::clickhouse, message,
};
use culprit_model::{
    UtcInstant,
    resources::{PopulationIntent, ScanRequestSummary},
    snapshot::{SnapshotBase, SnapshotBaseFields},
};
use std::time::Instant;

pub(crate) async fn snapshot(
    provider: &Provider,
    connection: &str,
    options: &SnapshotOptions,
) -> Result<SnapshotDraft> {
    options.require_default_workload_population()?;
    let client = provider.client.session()?;
    let started = Instant::now();
    let owner = identity::read(&client).await?;
    let taken = owner.clock()?;
    let window = Window::ending(taken, options.window_in_minutes())?;
    let mut coverage = Coverage::default();
    let (tables, columns) = crate::catalog::read(&client, &owner, &mut coverage).await;
    provider.require_settled()?;
    let workload_read = WorkloadLog::READ;
    let mut workload = coverage.read(
        &workload_read.source,
        WorkloadLog::capture(
            &client,
            &owner,
            &window,
            options.top_queries,
            options.window_in_minutes(),
            client.endpoint_labels(),
        )
        .await,
    );
    if let Some(data) = &mut workload {
        coverage
            .read(&LogTimeline::READ.source, LogTimeline::attach(&client, &owner, &window, &mut data.workload).await);
        coverage.delivered(Capability::ClickHouseQueryLog);
    }
    coverage.note(workload_read.source.name, message!("provider.clickhouse.scope"));
    let mut points = Vec::new();
    for read in scan_health_reads() {
        let source = &read.source;
        if let Some(capture) =
            coverage.read(source, read.capture_health(&client, &owner, &window, read.row_limit).await)
        {
            coverage.completed(source, capture.rows.len());
            if !capture.complete {
                coverage.partial(source, message!("provider.clickhouse.truncated"));
            }
            points.extend(capture.rows);
        }
        provider.require_settled()?;
    }
    points.extend(ClickHouseNodePressure::latest(&points, taken.timestamp(), owner.uptime_s));
    let target = owner.target(&provider.host, provider.port);
    if identity::read(&client).await?.target(&provider.host, provider.port) != target {
        return Err(culprit_core::telemetry::CollectionStop::SourceChanged.error());
    }

    let (workload, workload_native) = clickhouse::split_workload(workload)?;
    let taken_at = instant(taken);
    let base = SnapshotBase::assemble(
        SnapshotBaseFields {
            id: taken_at.replace(['-', ':'], ""),
            taken_at: UtcInstant::parse(&taken_at)?,
            connection: connection.into(),
            environment: provider.environment,
            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
            server: identity::server(&owner),
            identity: Some(target),
            scan_request: Some(request_summary(options)),
            workload,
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
            pressure: None,
            deadlocks: None,
            evictions_before: None,
            sizes_before: None,
            notes: vec![],
            sources: vec![],
        },
        coverage,
    )?;
    Snapshot::from_parts(
        base,
        SnapshotNative {
            observations: points.into_iter().map(clickhouse::scan_observation).collect(),
            workload: workload_native,
            ..SnapshotNative::empty(client.engine().id())
        },
    )?
    .into_draft()
}

fn request_summary(options: &SnapshotOptions) -> ScanRequestSummary {
    ScanRequestSummary {
        window_minutes: options.window_minutes,
        top_queries: options.top_queries,
        plans: options.plans,
        population: PopulationIntent::Default,
        collect_shared_resources: options.collect_shared_resources,
        collect_request_memory: options.collect_request_memory,
        collect_memory_failures: options.collect_memory_failures,
        collect_native_failures: options.collect_native_failures,
        collect_session_memory: options.collect_session_memory,
        collect_page_wait_targets: options.collect_page_wait_targets,
        collect_task_space: options.collect_task_space,
    }
}

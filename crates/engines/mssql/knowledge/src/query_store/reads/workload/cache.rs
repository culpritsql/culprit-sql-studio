use super::*;
/// Workload from the plan cache, for databases without Query Store. Covers only what is still cached.
pub async fn from_plan_cache(
    client: &mut impl SqlServerSession,
    options: &SnapshotOptions,
    current_types: bool,
    budget: &culprit_protocol::CollectionBudget,
) -> culprit_model::Result<WorkloadResult> {
    let mut unread_counts = Vec::new();
    let rows = crate::plan_cache::reads::cached_runtime::summary(client, &mut unread_counts).await?;
    let mut coverage = Coverage::default();
    for source in [&crate::sources::QUERY_WAITS, &crate::sources::QUERY_COSTS] {
        coverage.not_applicable(source, culprit_model::message!("provider.mssql.plan_cache.no_query_details"));
    }
    coverage.unread_counts(&crate::sources::PLAN_CACHE, &unread_counts);
    if rows.iter().any(|summary| summary.counts.is_none()) {
        coverage.partial(
            &crate::sources::PLAN_CACHE,
            culprit_model::message!("provider.mssql.plan_cache.partial_statistics"),
        );
    }
    let rows: Vec<_> =
        rows.iter().filter_map(|summary| summary.counts.as_ref().map(|counts| (summary, counts))).collect();
    let all: Vec<QueryAgg> = rows
        .iter()
        .map(|(summary, counts)| QueryAgg {
            query_id: summary.query_hash.clone(),
            identity: None,
            plans: vec![PlanAgg::from_cache_summary(summary, counts)],
        })
        .collect();
    let window_hours =
        rows.iter().map(|(summary, _)| summary.oldest_entry_age_seconds as f64 / 3600.0).fold(0.0, f64::max);
    let totals = RuntimeTotals::measure(&all);
    let plan_counts: HashMap<String, f64> =
        rows.iter().map(|(summary, counts)| (summary.query_hash.clone(), f64::from(counts.plans))).collect();

    let selected = select_top(&all, options.top_queries as usize);
    let hashes: Vec<String> = selected.iter().map(|q| q.query_id.clone()).collect();
    let details = crate::plan_cache::reads::cached_statements::details(
        client,
        &hashes,
        options.plans as usize,
        budget,
        current_types,
    )
    .await?;

    if hashes.iter().enumerate().any(|(rank, hash)| {
        details.get(hash).is_none_or(|detail| {
            detail.statement.text().is_none() || (rank < options.plans as usize && detail.plan.text().is_none())
        })
    }) {
        coverage.partial(
            &crate::sources::PLAN_CACHE,
            culprit_model::message!("provider.mssql.plan_cache.partial_payloads"),
        );
    }
    let grammar = client.engine().grammar();
    let mut plans_parsed = 0;
    let mut plan_errors = 0;
    let queries = selected
        .iter()
        .enumerate()
        .map(|(rank, q)| {
            let detail = details.get(&q.query_id);
            let plan = if rank < options.plans as usize {
                detail.and_then(|d| d.plan.text().map(|xml| (d, xml))).and_then(|(detail, xml)| {
                    match mssql::parse_cached_statement(
                        xml,
                        mssql::CachedInputContext {
                            statement: &detail.context,
                            module_parameters: detail.module_parameters.as_ref(),
                            text: detail.statement.text(),
                            origin: mssql::PlanInputOrigin::OriginalNative { read: None },
                        },
                    ) {
                        Ok(mut p) => {
                            if mssql::set_current_type_schema(&mut p, detail.current_type_schema.clone().map(Box::new))
                                .is_err()
                            {
                                plan_errors += 1;
                                return None;
                            }
                            plans_parsed += 1;
                            Some(p)
                        }
                        Err(_) if mssql::is_empty(xml) => None,
                        Err(_) => {
                            plan_errors += 1;
                            None
                        }
                    }
                })
            } else {
                None
            };
            let mut stat = to_query_stat(q, None, plan, Vec::new(), grammar);
            let raw = detail.and_then(|d| d.statement.text());
            let (parameters, sql) = split_parameters(raw.unwrap_or_default());
            stat.query_hash = Some(q.query_id.clone());
            stat.parameters = parameters;
            stat.text = sql;
            stat.recompile_on_execution =
                raw.and_then(|raw| culprit_model::plan::DefinitionPayload::detect_recompile_on_execution(raw, grammar));
            stat.object_name = detail.and_then(|d| d.object_name.clone());
            stat.stddev_time_ms = None;
            stat.temporary_work = None;
            if plan_counts.get(&q.query_id).copied().unwrap_or(1.0) <= 1.0 {
                stat.plans.clear();
            }
            stat
        })
        .collect();

    // Each plan counts from its own compile: the time an hour of every entry's life, to weigh shares by (`share_of`).
    let window_end = rows
        .iter()
        .filter_map(|(summary, _)| UtcInstant::parse(&summary.last_seen_utc_estimate).ok())
        .max()
        .map(UtcInstant::into_string);
    let end = window_end.as_deref().and_then(culprit_model::format::epoch_seconds);
    let hourly_time_ms: f64 = rows
        .iter()
        .filter_map(|(summary, counts)| {
            let first = culprit_model::format::epoch_seconds(&summary.first_seen_utc_estimate)?;
            let hours = ((end? - first) / 3600.0).max(1.0 / 60.0);
            Some(counts.duration_us as f64 / 1000.0 / hours)
        })
        .sum();
    let workload = Workload {
        population: None,
        population_catalog: None,
        source_label: None,
        counter_set: None,
        eviction_rounds: None,
        history_inputs: Vec::new(),
        source: "Plan cache".into(),
        kind: Some(culprit_model::WorkloadKind::PlanCache),
        windowed: false,
        window_start: rows
            .iter()
            .filter_map(|(summary, _)| UtcInstant::parse(&summary.first_seen_utc_estimate).ok())
            .min()
            .map(UtcInstant::into_string),
        window_end,
        window_hours: rows.first().map(|_| window_hours),
        total_time_ms: totals.time_ms,
        total_cpu_ms: Some(totals.cpu_ms),
        recorded_totals: None,
        contributors: None,
        total_executions: totals.executions,
        query_count: totals.query_count,
        queries,
        timeline: None,
        untracked_time_ms: None,
        hourly_time_ms: (hourly_time_ms > 0.0).then_some(hourly_time_ms),
        min_logged_ms: None,
        log: None,
    };
    Ok(WorkloadResult {
        database: None,
        workload,
        query_identities: HashMap::new(),
        compilation_statements: HashMap::new(),
        waits: Vec::new(),
        plans_parsed,
        plan_errors,
        coverage,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::scripted::FakeRead;
    use culprit_model::{SourceState, coverage::source_outcome};

    /// The waits of the whole server still show what is gone. Only Query Store keeps them for each statement.
    #[tokio::test]
    async fn a_plan_cache_says_that_it_keeps_no_waits_or_costs_of_a_statement() {
        let mut reader = FakeRead::new(vec![Ok(vec![]), Ok(vec![]), Ok(vec![])]);
        let budget = crate::scan::application_budget();
        let read = from_plan_cache(&mut reader, &SnapshotOptions::default(), true, &budget).await.unwrap();
        let outcomes = read.coverage.outcomes();
        for source in [crate::sources::QUERY_WAITS, crate::sources::QUERY_COSTS] {
            let outcome = source_outcome(&outcomes, source.name).unwrap();
            assert_eq!(outcome.state, SourceState::NotApplicable, "{}", source.name);
            assert!(outcome.reason_text().unwrap().contains("plan cache"));
        }
    }
}

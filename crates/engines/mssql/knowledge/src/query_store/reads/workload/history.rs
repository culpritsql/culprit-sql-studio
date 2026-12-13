//! Query Store reads keep a single authority from the workload window through final validation.
use super::*;
/// Provisional workload inputs. The owner may acquire related facts before the existing final authority check.
pub async fn read_query_store<R: crate::session::SqlServerSession>(
    reader: &mut crate::query_store::reads::reader::Reader<R>,
    options: &SnapshotOptions,
) -> culprit_model::Result<WorkloadResult> {
    reader.select_population(options.workload_population.as_ref())?;
    let window_minutes = options.window_in_minutes();
    let rows = reader.summary(window_minutes).await?;
    let window = reader.window(window_minutes).await?;
    let all = aggregate_runtime(rows).map_err(|_| reader.source_changed())?;
    let total_time_ms: f64 = all.iter().map(QueryAgg::total_ms).sum();
    let total_cpu_ms: f64 = all.iter().map(|q| q.sum(|p| p.cpu_ms)).sum();
    let total_executions: f64 = all.iter().map(QueryAgg::executions).sum();
    let runtime_costs = all
        .iter()
        .filter_map(|query| query.runtime_costs().map(|costs| (query.query_id.clone(), costs)))
        .collect::<HashMap<_, _>>();
    let total_log_bytes = (runtime_costs.len() == all.len())
        .then(|| all.iter().map(|query| runtime_costs[&query.query_id].log_bytes).sum::<Option<f64>>())
        .flatten()
        .filter(|total| total.is_finite());
    let log_sum_unrepresentable =
        runtime_costs.values().all(|costs| costs.log_bytes.is_some()) && total_log_bytes.is_none();

    // The queries the optimizer asked for a missing index for, when SQL Server says which (2019+, Azure SQL), join the
    // top ones, so the missing-index finding can name them. A failure here leaves the finding without them.
    let askers = reader.missing_index_askers().await.unwrap_or_default();
    let selected = select_queries(&all, options.top_queries as usize, &askers);
    let ids: Vec<String> = selected.iter().map(|q| q.query_id.clone()).collect();
    let query_identities = selected
        .iter()
        .filter_map(|query| query.identity.clone().map(|identity| (query.query_id.clone(), identity)))
        .collect::<HashMap<_, _>>();
    let plan_identities = selected
        .iter()
        .flat_map(|query| query.plans.iter())
        .filter_map(|plan| plan.identity.clone().map(|identity| (plan.plan_id.clone(), identity)))
        .collect::<HashMap<_, _>>();

    let texts = reader
        .query_definitions(&ids, &query_identities, 256 * 1024)
        .await?
        .into_iter()
        .map(|row| (row.id.clone(), row))
        .collect::<HashMap<_, _>>();
    if selected.iter().any(|query| {
        query.identity.is_none()
            || texts.get(&query.query_id).and_then(|definition| definition.query.as_ref()) != query.identity.as_ref()
    }) {
        return Err(reader.source_changed());
    }
    let plan_ids: Vec<String> = selected
        .iter()
        .take(options.plans as usize)
        .filter_map(|query| query.current_plan().map(|plan| plan.plan_id.clone()))
        .collect();
    let definitions = reader.plan_definitions(&plan_ids, &plan_identities, 2 * 1024 * 1024).await?;
    if definitions.iter().any(|definition| {
        let expected = plan_identities.get(&definition.id);
        expected.is_none() || definition.plan.as_ref() != expected
    }) {
        return Err(reader.source_changed());
    }
    let plans_xml = definitions
        .into_iter()
        .filter_map(|row| row.payload.text().map(|text| (row.id.clone(), text.to_owned())))
        .collect::<HashMap<_, _>>();

    let all_plan_ids: Vec<String> =
        selected.iter().flat_map(|query| query.plans.iter().map(|plan| plan.plan_id.clone())).collect();
    let mut coverage = Coverage::default();
    if reader.variant_family_availability() == crate::query_store::reads::variants_sql::Availability::Unavailable {
        coverage.partial(
            &crate::sources::QUERY_STORE,
            culprit_model::message!("provider.mssql.variant_family.unavailable"),
        );
    }
    let wait_result = reader.waits(window_minutes, Some(&all_plan_ids)).await;
    if let Err(error) = &wait_result
        && crate::session::stops_remaining_reads(error)
    {
        return Err(error.clone());
    }
    let wait_rows = coverage.read(
        &crate::sources::QUERY_WAITS,
        wait_result.map_err(|error| {
            if error.code == culprit_model::ErrorCode::PermissionDenied {
                error.with_hint(waits_grant())
            } else {
                error
            }
        }),
    );
    let known = waits::fold(wait_rows.as_deref().unwrap_or_default());
    if wait_rows.is_some() && window.capture != WaitCaptureState::Enabled {
        coverage.partial(&crate::sources::QUERY_WAITS, waits_not_captured());
    }
    if wait_rows.is_some() {
        // Query Store exposes its current mode, not capture continuity or independent wait cleanup over old intervals.
        coverage.partial(
            &crate::sources::QUERY_WAITS,
            culprit_model::message!("provider.mssql.query_waits.capture_history_unverified"),
        );
    }
    note_unknown_waits(&mut coverage, &known.unknown_categories);
    let mut plan_waits: HashMap<String, Vec<waits::Summary>> = HashMap::new();
    for row in wait_rows.into_iter().flatten() {
        if let Some(plan_id) = &row.plan_id {
            plan_waits.entry(plan_id.clone()).or_default().push(row);
        }
    }
    let waits = match reader.waits(window_minutes, None).await {
        Ok(rows) => {
            let folded = waits::fold(&rows);
            note_unknown_waits(&mut coverage, &folded.unknown_categories);
            folded.values
        }
        Err(error) if crate::session::stops_remaining_reads(&error) => return Err(error),
        Err(error) => {
            coverage.partial(&crate::sources::QUERY_WAITS, error.message_source());
            Vec::new()
        }
    };

    let window_hours = window.hours;
    let window_end = window.end.clone();
    let trend_ids: Vec<String> = selected.iter().take(TREND_QUERIES).map(|q| q.query_id.clone()).collect();
    // Trends are a bonus: a failure here must not cost the scan its workload.
    let (mut timeline, mut trends) = match crate::query_store::reads::timeline::collect(
        reader,
        window_minutes,
        window_hours,
        window_end.as_deref(),
        &trend_ids,
    )
    .await
    {
        Ok(Some((timeline, trends))) => {
            if trends.values().any(|trend| trend.time_ms.iter().chain(&trend.executions).any(Option::is_none)) {
                coverage.note(
                    crate::sources::QUERY_STORE.name,
                    culprit_model::message!("provider.mssql.query_store.timeline_incomplete"),
                );
            }
            (Some(timeline), trends)
        }
        Err(error) if crate::session::stops_remaining_reads(&error) => return Err(error),
        Err(error) => {
            coverage.partial(&crate::sources::QUERY_STORE, error.message_source());
            (None, HashMap::new())
        }
        Ok(None) => (None, HashMap::new()),
    };

    let grammar = reader.engine().grammar();
    let mut plans_parsed = 0;
    let mut plan_errors = 0;
    let mut queries: Vec<QueryStat> = selected
        .iter()
        .filter(|query| texts.get(&query.query_id).is_none_or(|definition| !definition.origin.is_culprit()))
        .map(|q| {
            let current = q.current_plan();
            let plan = current.and_then(|p| plans_xml.get(&p.plan_id)).and_then(|xml| match mssql::parse(xml) {
                Ok(plan) => {
                    plans_parsed += 1;
                    Some(plan)
                }
                Err(_) if mssql::is_empty(xml) => None,
                Err(_) => {
                    plan_errors += 1;
                    None
                }
            });
            let text = texts.get(&q.query_id);
            let query_waits =
                waits::fold(q.plans.iter().flat_map(|p| plan_waits.get(&p.plan_id).into_iter().flatten()));
            let mut stat = to_query_stat(q, text, plan, query_waits.values, grammar);
            stat.waits_coverage = Some(waits::coverage(false));
            stat.plan_id = stat.plan.as_ref().and(current).map(|p| p.plan_id.clone());
            stat.trend = trends.remove(&q.query_id);
            stat.costs = runtime_costs
                .get(&q.query_id)
                .map(|costs| crate::scan_workload::QueryCosts {
                    measurements: costs.query_costs(total_log_bytes),
                    compile_history: None,
                })
                .filter(|costs| !costs.is_empty());
            stat
        })
        .collect();
    // Compiled values and SQL Server 2022 variants are a bonus as well.
    crate::query_store::reads::spread::attach(reader, &mut queries, &plan_identities, &mut coverage).await?;
    coverage.completed(&crate::sources::QUERY_COSTS, queries.len());
    if runtime_costs.len() != all.len()
        || log_sum_unrepresentable
        || runtime_costs.values().any(|costs| !costs.is_complete())
    {
        coverage.partial(
            &crate::sources::QUERY_COSTS,
            culprit_model::message!("provider.mssql.query_costs.partial_population"),
        );
    }
    if reader.accepts_local_capture() == Some(false) {
        coverage
            .partial(&crate::sources::QUERY_STORE, culprit_model::message!("provider.mssql.query_store.history_only"));
    }
    let window = reader.window(window_minutes).await?;
    let window_hours = window.start.as_ref().zip(window.end.as_ref()).map(|_| window.hours);
    let window_end = window.end.clone();
    if let Some(timeline) = &mut timeline {
        timeline.end = window_end.clone().ok_or_else(crate::row::invalid_data)?;
    }

    let population = reader.selected_population()?;
    let population_catalog = reader.population_catalog().cloned();
    let source_message = population.as_ref().and_then(|selected| {
        population_catalog
            .as_ref()?
            .populations
            .iter()
            .find(|population| &population.identity == selected)
            .map(|population| population.label.clone())
    });
    let workload = Workload {
        population,
        population_catalog,
        source_label: source_message.map(culprit_model::LocalizedText::new),
        counter_set: None,
        history_inputs: Vec::new(),
        source: "Query Store".into(),
        kind: Some(culprit_model::WorkloadKind::IntervalHistory),
        windowed: true,
        window_start: window.start,
        window_end,
        window_hours,
        total_time_ms,
        total_cpu_ms: Some(total_cpu_ms),
        total_executions,
        query_count: all.len() as f64,
        queries,
        timeline,
        untracked_time_ms: None,
        hourly_time_ms: None,
        min_logged_ms: None,
        log: None,
    };
    Ok(WorkloadResult {
        database: Some(window.database),
        workload,
        query_identities,
        compilation_statements: texts
            .values()
            .filter_map(|definition| {
                crate::query_store::reads::statement::CompilationStatement::from_definition_in(
                    definition,
                    reader.engine().grammar(),
                )
            })
            .map(|definition| (definition.identity.query_id.clone(), definition))
            .collect(),
        waits,
        plans_parsed,
        plan_errors,
        coverage,
    })
}

pub async fn finish_query_store<R: SqlServerSession>(
    reader: &mut crate::query_store::reads::reader::Reader<R>,
    coverage: &mut Coverage,
    window_minutes: u32,
) -> culprit_model::Result<crate::query_store::reads::window_sql::FrozenWindow> {
    verify_runtime_window(reader, coverage).await?;
    reader.window(window_minutes).await
}

pub async fn verify_runtime_window<R: SqlServerSession>(
    reader: &mut crate::query_store::reads::reader::Reader<R>,
    coverage: &mut Coverage,
) -> culprit_model::Result<()> {
    if reader.is_population_batch() {
        // These are provisional inputs. The batch owner performs one real post-dataset check before any publish.
        return Ok(());
    }
    use crate::query_store::reads::window_sql::WindowVerification;
    match reader.verify_window().await? {
        WindowVerification::Unchanged => Ok(()),
        WindowVerification::WaitCaptureChanged => {
            coverage.partial(
                &crate::sources::QUERY_WAITS,
                culprit_protocol::CollectionStop::SourceChanged.error().message_source(),
            );
            Ok(())
        }
        WindowVerification::RuntimePopulationChanged => Err(culprit_protocol::CollectionStop::SourceChanged.error()),
    }
}

fn note_unknown_waits(coverage: &mut Coverage, categories: &std::collections::BTreeSet<String>) {
    if !categories.is_empty() {
        coverage.partial(
            &crate::sources::QUERY_WAITS,
            culprit_model::message!(
                "provider.mssql.query_waits.unknown_categories",
                categories = categories.iter().map(String::as_str).collect::<Vec<_>>().join(", ")
            ),
        );
    }
}

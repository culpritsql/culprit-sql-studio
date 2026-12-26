//! Query Store reads keep a single authority from the workload window through final validation.
use super::*;
use crate::query_store::reads::{
    definitions::{Definition, MAX_PLAN_BYTES, MAX_QUERY_BYTES},
    payload::Payload,
    reader::Reader,
    runtime::ExecutionCosts,
    spread,
    statement::CompilationStatement,
    timeline,
    window_sql::FrozenWindow,
};
use crate::session::stops_remaining_reads;
use culprit_model::{
    GrammarProfile, Result,
    workload::{QueryTrend, Timeline},
};

/// Provisional workload inputs. The owner may acquire related facts before the final authority check.
pub async fn read_query_store<R: SqlServerSession>(
    reader: &mut Reader<R>,
    options: &SnapshotOptions,
) -> Result<WorkloadResult> {
    reader.select_population(options.workload_population.as_ref())?;
    let minutes = options.window_in_minutes();
    let rows = reader.summary(minutes).await?;
    let window = reader.window(minutes).await?;
    let all = aggregate_runtime(rows).map_err(|_| reader.source_changed())?;
    let totals = RuntimeTotals::measure(&all);
    let costs = PopulationCosts::measure(&all);

    // Keep SQL Server's missing-index requesters even when they fall outside the heaviest queries.
    let askers = reader.missing_index_askers().await?;
    let selected = select_queries(&all, options.top_queries as usize, Some(&askers));
    let definitions = SelectedDefinitions::read(reader, &selected, options.plans as usize).await?;
    let mut coverage = Coverage::default();
    coverage.unread_counts(&crate::sources::QUERY_STORE, reader.unread_counts());
    askers.record(&mut coverage);
    if reader.variant_family_availability() == crate::query_store::reads::variants_sql::Availability::Unavailable {
        coverage.partial(
            &crate::sources::QUERY_STORE,
            culprit_model::message!("provider.mssql.variant_family.unavailable"),
        );
    }

    let waits = WaitEvidence::read(reader, minutes, window.capture, &selected, &mut coverage).await?;
    let (timeline, trends) = read_trends(reader, minutes, &window, &selected, &mut coverage).await?;
    let QueryRows { mut queries, plans_parsed, plan_errors } =
        project_queries(&selected, &definitions, &waits, trends, &costs, reader.engine().grammar());
    spread::attach(reader, &mut queries, &definitions.plan_identities, &mut coverage).await?;
    costs.record(&mut coverage, queries.len());
    if reader.accepts_local_capture() == Some(false) {
        coverage
            .partial(&crate::sources::QUERY_STORE, culprit_model::message!("provider.mssql.query_store.history_only"));
    }

    // Shape the result from the held reader's bounds after all supplementary reads.
    let window = reader.window(minutes).await?;
    let workload = interval_workload(reader, &window, totals, queries, timeline)?;
    Ok(WorkloadResult {
        database: Some(window.database),
        workload,
        compilation_statements: definitions.compilation_statements(reader.engine().grammar()),
        query_identities: definitions.query_identities,
        waits: waits.population,
        plans_parsed,
        plan_errors,
        coverage,
    })
}

/// Log shares need measurements from the whole population, including unranked queries.
struct PopulationCosts {
    by_query: HashMap<String, ExecutionCosts>,
    total_log_bytes: Option<f64>,
    complete: bool,
}

impl PopulationCosts {
    fn measure(all: &[QueryAgg]) -> Self {
        let by_query = all
            .iter()
            .filter_map(|query| query.runtime_costs().map(|costs| (query.query_id.clone(), costs)))
            .collect::<HashMap<_, _>>();
        // Sum in runtime order, independent of the hash map iteration order.
        let measured_all = by_query.len() == all.len();
        let total_log_bytes = measured_all
            .then(|| all.iter().map(|query| by_query[&query.query_id].log_bytes).sum::<Option<f64>>())
            .flatten()
            .filter(|total| total.is_finite());
        let log_sum_unrepresentable =
            by_query.values().all(|costs| costs.log_bytes.is_some()) && total_log_bytes.is_none();
        let complete = measured_all && !log_sum_unrepresentable && by_query.values().all(ExecutionCosts::is_complete);
        Self { by_query, total_log_bytes, complete }
    }

    fn for_query(&self, id: &str) -> Option<crate::scan_workload::QueryCosts> {
        let costs = self.by_query.get(id)?;
        let costs = crate::scan_workload::QueryCosts {
            measurements: costs.query_costs(self.total_log_bytes),
            compile_history: None,
        };
        (!costs.is_empty()).then_some(costs)
    }

    fn record(&self, coverage: &mut Coverage, count: usize) {
        coverage.completed(&crate::sources::QUERY_COSTS, count);
        if !self.complete {
            coverage.partial(
                &crate::sources::QUERY_COSTS,
                culprit_model::message!("provider.mssql.query_costs.partial_population"),
            );
        }
    }
}

/// Keep native identities for the whole selection, even when only some plans fit the payload budget.
struct SelectedDefinitions {
    query_identities: HashMap<String, NativeQueryIdentity>,
    plan_identities: HashMap<String, NativePlanIdentity>,
    texts: HashMap<String, Definition>,
    plans_xml: HashMap<String, String>,
}

impl SelectedDefinitions {
    async fn read<R: SqlServerSession>(
        reader: &mut Reader<R>,
        selected: &[&QueryAgg],
        plan_limit: usize,
    ) -> Result<Self> {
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
            .query_definitions(&ids, &query_identities, MAX_QUERY_BYTES)
            .await?
            .into_iter()
            .map(|row| (row.id.clone(), row))
            .collect::<HashMap<_, _>>();
        if selected.iter().any(|query| {
            query.identity.is_none()
                || texts.get(&query.query_id).and_then(|definition| definition.query.as_ref())
                    != query.identity.as_ref()
        }) {
            return Err(reader.source_changed());
        }
        let plan_ids: Vec<String> = selected
            .iter()
            .take(plan_limit)
            .filter_map(|query| query.current_plan().map(|plan| plan.plan_id.clone()))
            .collect();
        let definitions = reader.plan_definitions(&plan_ids, &plan_identities, MAX_PLAN_BYTES).await?;
        if definitions.iter().any(|definition| {
            let expected = plan_identities.get(&definition.id);
            expected.is_none() || definition.plan.as_ref() != expected
        }) {
            return Err(reader.source_changed());
        }
        let plans_xml = definitions
            .into_iter()
            .filter_map(|row| match row.payload {
                Payload::Text(xml) => Some((row.id, xml)),
                Payload::Unavailable(_) => None,
            })
            .collect::<HashMap<_, _>>();

        Ok(Self { query_identities, plan_identities, texts, plans_xml })
    }

    fn compilation_statements(&self, grammar: &GrammarProfile) -> HashMap<String, CompilationStatement> {
        self.texts
            .values()
            .filter_map(|definition| CompilationStatement::from_definition_in(definition, grammar))
            .map(|definition| (definition.identity.query_id.clone(), definition))
            .collect()
    }
}

/// Per-plan waits and the independent database rollup have different failure and coverage rules.
struct WaitEvidence {
    by_plan: HashMap<String, Vec<waits::Summary>>,
    population: Vec<WaitStat>,
}

impl WaitEvidence {
    async fn read<R: SqlServerSession>(
        reader: &mut Reader<R>,
        minutes: u32,
        capture: WaitCaptureState,
        selected: &[&QueryAgg],
        coverage: &mut Coverage,
    ) -> Result<Self> {
        let all_plan_ids: Vec<String> =
            selected.iter().flat_map(|query| query.plans.iter().map(|plan| plan.plan_id.clone())).collect();
        let wait_result = reader.waits(minutes, Some(&all_plan_ids)).await;
        if let Err(error) = &wait_result
            && stops_remaining_reads(error)
        {
            return Err(error.clone());
        }
        let wait_rows = crate::sources::read(coverage, &crate::sources::QUERY_WAITS, wait_result, waits_grant);
        let known = waits::fold(wait_rows.as_deref().unwrap_or_default());
        if wait_rows.is_some() && capture != WaitCaptureState::Enabled {
            coverage.partial(&crate::sources::QUERY_WAITS, waits_not_captured());
        }
        if wait_rows.is_some() {
            // Query Store exposes its current mode, not capture continuity or independent wait cleanup over old intervals.
            coverage.partial(
                &crate::sources::QUERY_WAITS,
                culprit_model::message!("provider.mssql.query_waits.capture_history_unverified"),
            );
        }
        note_unknown_waits(coverage, &known.unknown_categories);
        let mut by_plan: HashMap<String, Vec<waits::Summary>> = HashMap::new();
        for row in wait_rows.into_iter().flatten() {
            if let Some(plan_id) = &row.plan_id {
                by_plan.entry(plan_id.clone()).or_default().push(row);
            }
        }
        let population = match reader.waits(minutes, None).await {
            Ok(rows) => {
                let folded = waits::fold(&rows);
                note_unknown_waits(coverage, &folded.unknown_categories);
                folded.values
            }
            Err(error) if stops_remaining_reads(&error) => return Err(error),
            Err(error) => {
                coverage.partly_failed(&crate::sources::QUERY_WAITS, &error, crate::sources::QUERY_WAITS.needs);
                Vec::new()
            }
        };

        Ok(Self { by_plan, population })
    }

    fn for_query(&self, query: &QueryAgg) -> Vec<WaitStat> {
        waits::fold(query.plans.iter().flat_map(|plan| self.by_plan.get(&plan.plan_id).into_iter().flatten())).values
    }
}

/// Optional trends can degrade independently. Session stops still abort the workload.
async fn read_trends<R: SqlServerSession>(
    reader: &mut Reader<R>,
    minutes: u32,
    window: &FrozenWindow,
    selected: &[&QueryAgg],
    coverage: &mut Coverage,
) -> Result<(Option<Timeline>, HashMap<String, QueryTrend>)> {
    let ids: Vec<String> = selected.iter().take(TREND_QUERIES).map(|q| q.query_id.clone()).collect();
    match timeline::collect(reader, minutes, window.hours, window.end.as_deref(), &ids).await {
        Ok(Some((timeline, trends))) => {
            if trends.values().any(|trend| trend.time_ms.iter().chain(&trend.executions).any(Option::is_none)) {
                coverage.note(
                    crate::sources::QUERY_STORE.name,
                    culprit_model::message!("provider.mssql.query_store.timeline_incomplete"),
                );
            }
            Ok((Some(timeline), trends))
        }
        Err(error) if stops_remaining_reads(&error) => Err(error),
        Err(error) => {
            coverage.source_failed(&crate::sources::QUERY_STORE_TIMELINE, &error);
            Ok((None, HashMap::new()))
        }
        Ok(None) => Ok((None, HashMap::new())),
    }
}

struct QueryRows {
    queries: Vec<QueryStat>,
    plans_parsed: usize,
    plan_errors: usize,
}

fn project_queries(
    selected: &[&QueryAgg],
    definitions: &SelectedDefinitions,
    waits: &WaitEvidence,
    mut trends: HashMap<String, QueryTrend>,
    costs: &PopulationCosts,
    grammar: &GrammarProfile,
) -> QueryRows {
    let mut plans_parsed = 0;
    let mut plan_errors = 0;
    let queries = selected
        .iter()
        .filter(|query| definitions.texts.get(&query.query_id).is_none_or(|definition| !definition.origin.is_culprit()))
        .map(|q| {
            let current = q.current_plan();
            let plan =
                current.and_then(|p| definitions.plans_xml.get(&p.plan_id)).and_then(|xml| match mssql::parse(xml) {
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
            let text = definitions.texts.get(&q.query_id);
            let mut stat = to_query_stat(q, text, plan, waits.for_query(q), grammar);
            stat.waits_coverage = Some(waits::coverage(false));
            stat.plan_id = stat.plan.as_ref().and(current).map(|p| p.plan_id.clone());
            stat.trend = trends.remove(&q.query_id);
            stat.costs = costs.for_query(&q.query_id);
            stat
        })
        .collect();
    QueryRows { queries, plans_parsed, plan_errors }
}

fn interval_workload<R: SqlServerSession>(
    reader: &Reader<R>,
    window: &FrozenWindow,
    totals: RuntimeTotals,
    queries: Vec<QueryStat>,
    mut timeline: Option<Timeline>,
) -> Result<Workload> {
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
    Ok(Workload {
        population,
        population_catalog,
        source_label: source_message.map(culprit_model::LocalizedText::new),
        counter_set: None,
        eviction_rounds: None,
        history_inputs: Vec::new(),
        source: "Query Store".into(),
        kind: Some(culprit_model::WorkloadKind::IntervalHistory),
        windowed: true,
        window_start: window.start.clone(),
        window_end,
        window_hours,
        total_time_ms: totals.time_ms,
        total_cpu_ms: Some(totals.cpu_ms),
        recorded_totals: None,
        contributors: None,
        total_executions: totals.executions,
        query_count: totals.query_count,
        queries,
        timeline,
        untracked_time_ms: None,
        hourly_time_ms: None,
        min_logged_ms: None,
        log: None,
    })
}

pub async fn finish_query_store<R: SqlServerSession>(
    reader: &mut Reader<R>,
    coverage: &mut Coverage,
    window_minutes: u32,
) -> Result<FrozenWindow> {
    verify_runtime_window(reader, coverage).await?;
    reader.window(window_minutes).await
}

pub async fn verify_runtime_window<R: SqlServerSession>(reader: &mut Reader<R>, coverage: &mut Coverage) -> Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query_store::reads::replicas::Population;
    use culprit_model::workload::StatementOrigin;

    #[test]
    fn projection_keeps_rank_and_plan_waits_when_a_monitoring_query_is_filtered() {
        let plan = |id: &str, total_ms| PlanAgg { plan_id: id.into(), total_ms, executions: 1.0, ..Default::default() };
        let all = [
            QueryAgg { query_id: "1".into(), plans: vec![plan("10", 50.0)], ..Default::default() },
            QueryAgg { query_id: "2".into(), plans: vec![plan("20", 60.0)], ..Default::default() },
            QueryAgg { query_id: "3".into(), plans: vec![plan("30", 70.0), plan("31", 20.0)], ..Default::default() },
        ];
        let totals = RuntimeTotals::measure(&all);
        let selected = select_top(&all, 3);
        let definition = |id: &str, origin| Definition {
            id: id.into(),
            origin,
            query: None,
            plan: None,
            variant_family: None,
            object_name: None,
            payload: Payload::Text("SELECT 1".into()),
        };
        let definitions = SelectedDefinitions {
            query_identities: HashMap::new(),
            plan_identities: HashMap::new(),
            texts: HashMap::from([
                ("1".into(), definition("1", StatementOrigin::Unknown)),
                ("2".into(), definition("2", StatementOrigin::CulpritMonitoring)),
                ("3".into(), definition("3", StatementOrigin::Application)),
            ]),
            plans_xml: HashMap::from([
                ("10".into(), "<ShowPlanXML><Statements/></ShowPlanXML>".into()),
                ("20".into(), "<ignored".into()),
                ("30".into(), "<malformed".into()),
            ]),
        };
        let waits = WaitEvidence {
            by_plan: [("20", 99), ("30", 3), ("31", 4)]
                .into_iter()
                .map(|(id, total_ms)| {
                    let row = waits::Summary {
                        population: Population::Unpartitioned,
                        plan_id: Some(id.into()),
                        category_id: 3,
                        category: "Lock".into(),
                        total_ms,
                    };
                    (id.into(), vec![row])
                })
                .collect(),
            population: Vec::new(),
        };
        let rows = project_queries(
            &selected,
            &definitions,
            &waits,
            HashMap::new(),
            &PopulationCosts::measure(&all),
            culprit_mssql_portable::PROFILE.grammar(),
        );
        assert_eq!((totals.time_ms, totals.executions, totals.query_count), (200.0, 4.0, 3.0));
        assert_eq!(rows.queries.iter().map(|query| query.id.as_str()).collect::<Vec<_>>(), ["3", "1"]);
        assert_eq!(rows.queries[0].waits[0].wait_ms, Some(7.0));
        assert!(rows.queries[1].waits.is_empty());
        assert_eq!((rows.plans_parsed, rows.plan_errors), (0, 1));
        assert!(rows.queries.iter().all(|query| query.plan_id.is_none() && query.costs.is_none()));
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod window_tests;

#[cfg(test)]
mod identity_tests;

#[cfg(test)]
mod parameter_tests;

#[cfg(test)]
mod replica_tests;

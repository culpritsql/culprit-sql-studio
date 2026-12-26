use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{
    Period, WorkloadKind,
    workload::{QueryCosts, QueryStat, Workload},
};

/// Native resource distributions follow the exact family ids in the portable workload.
pub struct CapturedWorkload {
    pub workload: Workload,
    pub resources: std::collections::BTreeMap<String, ClickHouseQueryResources>,
}

pub struct PositionedWorkload {
    pub workload: Workload,
    pub resources: Vec<(usize, ClickHouseQueryResources)>,
}

impl CapturedWorkload {
    /// Bind native distributions to positions in their own portable query population.
    pub fn into_positioned(self) -> Result<PositionedWorkload> {
        let Self { workload, mut resources } = self;
        let mut families = std::collections::BTreeSet::new();
        let mut positioned = Vec::new();
        for (position, query) in workload.queries.iter().enumerate() {
            if !families.insert(query.id.as_str()) {
                return Err(CollectionStop::InvalidPage.error());
            }
            if let Some(distribution) = resources.remove(&query.id) {
                positioned.push((position, distribution));
            }
        }
        if !resources.is_empty() {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(PositionedWorkload { workload, resources: positioned })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHousePopulation {
    pub executions: u64,
    pub elapsed_ms: u64,
    pub families: u64,
}

impl ClickHousePopulation {
    pub fn workload(&self, from: String, until: String, hours: f64, queries: Vec<QueryStat>) -> Workload {
        Workload {
            population: None,
            population_catalog: None,
            source: "system.query_log".into(),
            source_label: Some(culprit_model::message!("provider.clickhouse.history").into()),
            kind: Some(WorkloadKind::TerminalQueryLog),
            windowed: true,
            log: None,
            window_start: Some(from),
            window_end: Some(until),
            window_hours: Some(hours),
            total_time_ms: self.elapsed_ms as f64,
            total_cpu_ms: None,
            recorded_totals: None,
            contributors: None,
            total_executions: self.executions as f64,
            query_count: self.families as f64,
            queries,
            timeline: None,
            untracked_time_ms: None,
            hourly_time_ms: None,
            min_logged_ms: None,
            history_inputs: vec![],
            counter_set: None,
            eviction_rounds: None,
        }
    }
}
impl ClickHouseQueryFamily {
    pub fn statement(&self, text: String) -> QueryStat {
        QueryStat {
            recompile_on_execution: None,
            text_is_cut: false,
            id: self.family.clone(),
            query_hash: Some(self.family.clone()),
            text,
            executions: self.executions as f64,
            total_time_ms: self.elapsed_ms as f64,
            mean_time_ms: self.elapsed_ms as f64 / self.executions as f64,
            max_time_ms: Some(self.max_ms as f64),
            rows: Some(self.rows_returned as f64),
            logical_reads: Some(self.rows_read as f64),
            first_seen: Some(self.first_seen.clone()),
            last_seen: Some(self.last_seen.clone()),
            costs: Some(QueryCosts { failed: Some(self.failures as f64), ..Default::default() }),
            native_identity: None,
            native_plan_identity: None,
            statement: None,
            requests: None,
            resolved_write_target: None,
            parameters: None,
            object_name: None,
            stddev_time_ms: None,
            cpu_time_ms: self.resources.as_ref().and_then(|r| r.cpu_ms(self.executions)),
            physical_reads: None,
            temporary_work: None,
            plans: vec![],
            variant_family: None,
            plan: None,
            waits: vec![],
            waits_coverage: None,
            trend: None,
            spread: None,
            rows_affected: None,
            plan_id: None,
            plan_history: None,
        }
    }
    pub fn redact_statement(&mut self) {
        self.sample.redact_for_grammar(culprit_clickhouse_portable::PROFILE.grammar);
    }
}

impl ClickHouseObservation {
    pub fn project_captured_workload(points: &[ClickHouseObservation]) -> Result<Option<CapturedWorkload>> {
        let mut families = points
            .iter()
            .filter_map(|point| match point {
                ClickHouseObservation::QueryFamily(family) => Some(family),
                _ => None,
            })
            .peekable();
        let Some(&first) = families.peek() else {
            return Ok(None);
        };
        let hours = Period { start: first.from.clone(), end: first.until.clone() }.hours();
        if hours <= 0.0 {
            return Err(DeliveryProblem::Integrity.error());
        }
        let mut queries = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let mut resources = std::collections::BTreeMap::new();
        for family in families {
            if family.from != first.from
                || family.until != first.until
                || family.population != first.population
                || !seen.insert(&family.family)
            {
                return Err(DeliveryProblem::Integrity.error());
            }
            let text = match &family.sample {
                DefinitionPayload::Available { text, .. } => text.clone(),
                DefinitionPayload::Unavailable { .. } => String::new(),
            };
            if family.node != first.node
                || family.database != first.database
                || !ClickHouseObservation::QueryFamily(family.clone()).is_valid()
            {
                return Err(DeliveryProblem::Integrity.error());
            }
            if let Some(distribution) = &family.resources {
                resources.insert(family.family.clone(), distribution.as_ref().clone());
            }
            queries.push(family.statement(text));
        }
        Ok(Some(CapturedWorkload {
            workload: first.population.workload(first.from.clone(), first.until.clone(), hours, queries),
            resources,
        }))
    }
}

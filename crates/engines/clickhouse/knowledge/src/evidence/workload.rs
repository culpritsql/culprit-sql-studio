use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{
    Period, WaitClass, WorkloadKind,
    waits::{QueryWaitCoverage, WaitStat},
    workload::{QueryCosts, QueryStat, Workload},
};
use culprit_protocol::saved_scan::MeasuredWorkload;

/// Native resource distributions follow the exact family ids in the portable workload.
pub struct CapturedWorkload {
    pub workload: Workload,
    pub resources: std::collections::BTreeMap<String, ClickHouseQueryResources>,
}

impl CapturedWorkload {
    /// Bind native distributions to positions in their own portable query population.
    pub fn into_positioned(self) -> Result<MeasuredWorkload<ClickHouseQueryResources>> {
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
        Ok(MeasuredWorkload { workload, costs: positioned })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHousePopulation {
    pub executions: u64,
    pub elapsed_ms: u64,
    pub families: u64,
    /// What all of them did in each full part of an hour, the oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<ClickHousePopulationPart>>", optional)]
    pub parts: Vec<ClickHousePopulationPart>,
}

/// What finished in five minutes for which the log had everything when it was read.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseLoggedWork {
    pub executions: u64,
    pub elapsed_ms: u64,
    pub cpu_us: u64,
    /// So many of them have no profile, so nobody knows their processor time.
    pub without_profile: u64,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHousePopulationPart {
    pub families: u64,
    pub work: ClickHouseLoggedWork,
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
/// A complete profile without a send event measured zero. A missing profile cannot establish that.
fn network_wait(microseconds: Option<u64>) -> (Vec<WaitStat>, Option<QueryWaitCoverage>) {
    let Some(microseconds) = microseconds else { return (Vec::new(), None) };
    let class = WaitClass::Network;
    let coverage = QueryWaitCoverage { classes: vec![class], complete: true };
    let waits = if microseconds == 0 {
        Vec::new()
    } else {
        vec![WaitStat {
            mechanism: None,
            category: Some(class),
            wait_type: Some("system.query_log.NetworkSendElapsedMicroseconds".into()),
            wait_ms: Some(microseconds as f64 / 1000.0),
            tasks: None,
        }]
    };
    (waits, Some(coverage))
}

impl ClickHouseQueryFamily {
    pub fn statement(&self, text: String) -> QueryStat {
        let resources = self.resources.as_deref();
        let (waits, waits_coverage) = network_wait(resources.and_then(|sample| sample.network_send_us));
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
            stddev_time_ms: resources.map(|sample| sample.stddev_ms),
            cpu_time_ms: resources.and_then(|sample| sample.cpu_ms(self.executions)),
            physical_reads: None,
            temporary_work: None,
            plans: vec![],
            variant_family: None,
            plan: None,
            waits,
            waits_coverage,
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
    pub fn activity(&self) -> Option<&ClickHouseActivityMinute> {
        match self {
            Self::ActivityMinute(minute) => Some(minute),
            _ => None,
        }
    }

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

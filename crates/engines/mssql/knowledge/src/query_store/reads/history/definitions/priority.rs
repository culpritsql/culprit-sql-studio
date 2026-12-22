//! Queue all plans of the top queries first. Rank across plans and execution outcomes
//! only for fetch order. The original measurements retain their native dimensions.
use crate::query_store::RuntimeMeasurement;
use crate::row::invalid_data;
use culprit_model::Result;
use culprit_model::runtime_measurement::RuntimeMetricKey;
use std::collections::{BTreeMap, BTreeSet};

const TOP_QUERIES_PER_METRIC: usize = 20;
const COSTS: [RuntimeMetricKey; 3] =
    [RuntimeMetricKey::CpuTime, RuntimeMetricKey::Duration, RuntimeMetricKey::LogicalReads];

#[derive(Default)]
pub(super) struct QueryCosts(BTreeMap<String, [f64; COSTS.len()]>);

impl QueryCosts {
    pub fn record(&mut self, query: &str, measurement: &RuntimeMeasurement) -> Result<()> {
        let executions = measurement.executions.parse::<u64>().map_err(|_| invalid_data())?;
        for metric in &measurement.metrics {
            if let Some(average) = metric.average {
                self.observe(query, &metric.key, executions, average)?;
            }
        }
        Ok(())
    }

    fn observe(&mut self, query: &str, metric: &RuntimeMetricKey, executions: u64, average: f64) -> Result<()> {
        let Some(index) = COSTS.iter().position(|key| key == metric) else {
            return Ok(());
        };
        let totals = self.0.entry(query.to_owned()).or_default();
        let total = totals[index] + executions as f64 * average;
        if !total.is_finite() || total < 0.0 {
            return Err(invalid_data());
        }
        totals[index] = total;
        Ok(())
    }

    pub fn top_queries(self) -> BTreeSet<String> {
        let mut result = BTreeSet::new();
        for index in 0..COSTS.len() {
            let mut rows: Vec<_> = self.0.iter().filter(|(_, cost)| cost[index] > 0.0).collect();
            // The input is ID-ordered, so ties remain deterministic across restarts.
            rows.sort_by(|(_, a), (_, b)| b[index].total_cmp(&a[index]));
            result.extend(rows.into_iter().take(TOP_QUERIES_PER_METRIC).map(|(id, _)| id.clone()));
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use RuntimeMetricKey::*;

    #[test]
    fn frequent_and_multi_plan_queries_compete_on_totals_for_each_resource() {
        let mut costs = QueryCosts::default();
        for n in 0..TOP_QUERIES_PER_METRIC {
            costs.observe(&n.to_string(), &CpuTime, 1, 100.0).unwrap();
        }
        costs.observe("cheap", &CpuTime, 1, 1.0).unwrap();
        costs.observe("frequent", &CpuTime, 101, 1.0).unwrap();
        costs.observe("two-plans", &CpuTime, 3, 25.0).unwrap();
        costs.observe("two-plans", &CpuTime, 3, 25.0).unwrap();
        costs.observe("long", &Duration, 1, 1.0).unwrap();
        costs.observe("reads", &LogicalReads, 1, 1.0).unwrap();
        let first = costs.top_queries();
        assert_eq!(first.len(), TOP_QUERIES_PER_METRIC + 2);
        assert!(["frequent", "two-plans", "long", "reads"].iter().all(|id| first.contains(*id)));
        assert!(!first.contains("cheap"));
    }
}

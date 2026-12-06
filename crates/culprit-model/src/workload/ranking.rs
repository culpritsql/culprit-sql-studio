//! Workload statement ranking order shared by CLI, MCP, and report views.

use serde::Deserialize;

use super::{QueryStat, Workload};

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QueryOrder {
    #[default]
    Time,
    Cpu,
    Reads,
    Executions,
}

impl QueryOrder {
    pub const ALL: [Self; 4] = [Self::Time, Self::Cpu, Self::Reads, Self::Executions];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Time => "time",
            Self::Cpu => "cpu",
            Self::Reads => "reads",
            Self::Executions => "executions",
        }
    }

    /// Time uses Culprit's measured share where available. Ties keep workload order.
    pub fn ranked<P, C, V, W, T>(
        self,
        workload: &Workload<P, C, V, W, T>,
        limit: usize,
    ) -> Vec<&QueryStat<P, C, V, W, T>> {
        let rank = |query: &QueryStat<P, C, V, W, T>| match self {
            Self::Time => workload.statement_share(query),
            Self::Cpu => query.cpu_time_ms.unwrap_or(0.0),
            Self::Reads => query.logical_reads.unwrap_or(0.0),
            Self::Executions => query.executions,
        };
        let mut queries: Vec<_> = workload.queries.iter().collect();
        queries.sort_by(|first, second| rank(second).total_cmp(&rank(first)));
        queries.truncate(limit);
        queries
    }
}

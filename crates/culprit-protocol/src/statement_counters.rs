//! One original cumulative statement counter point and its independently reset distributions.
use super::{NativeReadContext, SourcePartition};
use culprit_model::{
    MeasurementScope, NativeQueryIdentity, ResetMarker, Result, SharedResourceIdentity, SharedResourceKind,
    reports::statement_outcomes::StatementOutcomeCounts,
    runtime_measurement::{MAX_STATEMENT_METRICS, RuntimeMetric},
    time::valid_reset,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod block;
pub use block::{MAX_BLOCK_STATEMENTS, StatementCounterBlock};
mod earlier;
pub use earlier::EarlierTotals;
mod history;
pub use history::{CountedHistory, CountedNumbers, CountedSource, LoggedParts};
mod population;
pub use population::{StatementPopulation, StatementsSince, UnlistedStatements};
mod query_metrics;
pub use query_metrics::StatementQueryMetrics;
mod read;
mod shown;
mod snapshot;
mod temporary_work;
pub use read::{CountedStatements, StatementCounterRead, StatementPoint};
pub use shown::ShownStatements;
pub use snapshot::{StatementCounterSnapshot, StatementObservation};

pub use culprit_model::runtime_measurement::StatementCounter;

/// A position in an authenticated original, retained while an engine projects a statement population.
pub struct StatementCounterRow<'a> {
    pub position: usize,
    pub record_id: Option<&'a str>,
    pub sample: &'a StatementCounterSample,
    /// What the read before had of it. None if this read isn't compared with another.
    pub earlier: Option<&'a EarlierTotals>,
}

/// One read that accounts for the work of all statements, as the analysis of its engine takes it.
#[derive(Clone, Copy)]
pub struct StatementCapture<'a> {
    /// The native view that the counters come from.
    pub source: &'a str,
    pub context: &'a NativeReadContext,
    pub rows: &'a [StatementCounterRow<'a>],
    /// All statements of the server together, if the read counted them.
    pub all: Option<&'a StatementPopulation>,
}

/// The native projection names positions, not independently supplied SQL or identity payloads.
pub struct StatementContribution {
    pub id: String,
    pub counter: usize,
    pub definition: usize,
    /// Its position in the capture of the interval before, if the two were compared.
    pub preceding: Option<usize>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementDistribution {
    pub statistics: RuntimeMetric,
    pub reset: ResetMarker,
    pub extrema_reset: ResetMarker,
}
impl StatementDistribution {
    pub fn is_valid(&self) -> bool {
        self.statistics.is_valid() && valid_reset(&self.reset) && valid_reset(&self.extrema_reset)
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementCounterSample {
    /// Source-owned point membership. Native producers establish this before publication; labels never do.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub member: Option<SharedResourceIdentity>,
    pub identity: NativeQueryIdentity,
    /// A database observed on one distributed node is not a database-wide or cluster-wide total.
    pub scope: MeasurementScope,
    pub observed_at: culprit_model::UtcInstant,
    /// Unknown remains unknown: two observations alone do not establish a safe delta.
    pub reset: ResetMarker,
    pub totals: Vec<StatementCounter>,
    pub distributions: Vec<StatementDistribution>,
}
impl StatementCounterSample {
    pub fn matches_population(&self, context: &NativeReadContext) -> bool {
        self.matches_partition(&context.partition, context.has_qualified_local_owner())
    }

    pub fn matches_partition(&self, partition: &SourcePartition, owner_qualified: bool) -> bool {
        match self.scope {
            MeasurementScope::Database => true,
            MeasurementScope::Node => matches!(partition,
                SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) }
                    if owner_qualified && self.member.as_ref() == Some(member)),
            _ => false,
        }
    }

    /// Only source-declared semantic keys identify errors and warnings. The native owner supplies any retry counts.
    pub fn outcomes<Retries>(&self, retries: Option<Retries>) -> Result<StatementOutcomeCounts<Retries>> {
        if !self.is_valid() {
            return Err(crate::invalid_page());
        }
        Ok(temporary_work::RecordedTotals::read(&self.totals)?.outcomes(retries))
    }

    pub fn key(&self) -> Result<String> {
        self.identity.statement_counter_key()
    }
    pub fn is_valid(&self) -> bool {
        let mut distributions = std::collections::BTreeSet::new();
        self.identity.is_valid()
            && match (self.scope, self.member.as_ref()) {
                (MeasurementScope::Database, None) => true,
                (MeasurementScope::Node, Some(member)) => member.is_valid() && member.kind == SharedResourceKind::Node,
                _ => false,
            }
            && valid_reset(&self.reset)
            && !self.totals.is_empty()
            && valid_totals(&self.totals)
            && self.distributions.len() <= MAX_STATEMENT_METRICS
            && self
                .distributions
                .iter()
                .all(|distribution| distribution.is_valid() && distributions.insert(&distribution.statistics.key))
    }
}

fn valid_totals(counters: &[StatementCounter]) -> bool {
    let mut keys = std::collections::BTreeSet::new();
    counters.len() <= MAX_STATEMENT_METRICS
        && counters.iter().all(|metric| metric.is_valid() && keys.insert(&metric.key))
}

#[cfg(test)]
mod tests;

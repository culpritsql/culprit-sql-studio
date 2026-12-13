//! One original cumulative statement counter point and its independently reset distributions.
use super::{NativeReadContext, SourcePartition};
use chrono::DateTime;
use culprit_model::{
    MeasurementScope, NativeQueryIdentity, ResetMarker, Result, SharedResourceIdentity, SharedResourceKind,
    reports::statement_outcomes::StatementOutcomeCounts,
    runtime_measurement::{MAX_STATEMENT_METRICS, MeasurementValue, RuntimeMetric, RuntimeMetricKey},
    time::valid_reset,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod query_metrics;
pub use query_metrics::StatementQueryMetrics;
mod read;
mod temporary_work;
pub use read::{StatementCounterRead, StatementPoint};

pub use culprit_model::runtime_measurement::StatementCounter;

/// A position in an authenticated original, retained while an engine projects a statement population.
pub struct StatementCounterRow<'a> {
    pub position: usize,
    pub record_id: Option<&'a str>,
    pub sample: &'a StatementCounterSample,
}

/// The native projection names positions, not independently supplied SQL or identity payloads.
pub struct StatementContribution {
    pub id: String,
    pub counter: usize,
    pub definition: usize,
    pub earlier: Option<usize>,
    pub baseline: Option<usize>,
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
    pub observed_at: String,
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
        let total = |key| match self.totals.iter().find(|counter| counter.key == key).map(|counter| &counter.total) {
            None => Ok(None),
            Some(MeasurementValue::Integer(value)) => {
                culprit_model::Counter::from_native_decimal(value).map(Some).ok_or_else(crate::invalid_page)
            }
            Some(MeasurementValue::Real(_)) => Err(crate::invalid_page()),
        };
        Ok(StatementOutcomeCounts {
            errors: total(RuntimeMetricKey::Errors)?,
            warnings: total(RuntimeMetricKey::Warnings)?,
            retries,
        })
    }

    pub fn key(&self) -> Result<String> {
        self.identity.statement_counter_key()
    }
    pub fn is_valid(&self) -> bool {
        let mut keys = std::collections::BTreeSet::new();
        let mut distributions = std::collections::BTreeSet::new();
        self.identity.is_valid()
            && match (self.scope, self.member.as_ref()) {
                (MeasurementScope::Database, None) => true,
                (MeasurementScope::Node, Some(member)) => member.is_valid() && member.kind == SharedResourceKind::Node,
                _ => false,
            }
            && valid_reset(&self.reset)
            && self.observed_at.len() <= 64
            && DateTime::parse_from_rfc3339(&self.observed_at).is_ok()
            && !self.totals.is_empty()
            && self.totals.len() <= MAX_STATEMENT_METRICS
            && self.totals.iter().all(|metric| metric.is_valid() && keys.insert(&metric.key))
            && self.distributions.len() <= MAX_STATEMENT_METRICS
            && self
                .distributions
                .iter()
                .all(|distribution| distribution.is_valid() && distributions.insert(&distribution.statistics.key))
    }
}

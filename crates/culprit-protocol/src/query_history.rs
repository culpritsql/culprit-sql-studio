//! Immutable source metadata for a query history interval.
use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{
    identity::{MAX_NATIVE_QUALIFIERS, native_properties_valid},
    time::TelemetryInterval,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    NativeReadContext,
    runtime_population::{MAX_QUERY_HISTORY_DIMENSION_VALUES, NativeRuntimePopulationCatalog},
    valid_key,
    wait_semantics::QueryWaitSemantics,
};

mod completion;
mod owner;
mod populations;
mod recording;
#[cfg(test)]
mod tests;
mod unlisted;
pub use owner::{QueryIdGeneration, QueryIdOwner};
pub use populations::{QueryExecutionPopulation, QueryHistoryPopulationBinding, QueryHistoryPopulationBindingEntry};
pub use recording::{IntervalRecording, PartlyRecorded};
pub use unlisted::RestOfPopulation;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueryHistoryDescription {
    pub interval: TelemetryInterval,
    pub recording: IntervalRecording,
    /// Actual native acquisition owner, independent of the data namespace and historical execution populations.
    /// None means the source did not acquire this capability; it never authorizes member-local work.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub acquisition_owner: Option<Box<NativeReadContext>>,
    pub query_ids: QueryIdGeneration,
    /// Native execution groups available at capture time, independent of the connected physical compute member.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub population_catalog: Option<NativeRuntimePopulationCatalog>,
    /// Explicit source-owned membership, independent of opaque native qualifier names and comparison cohorts.
    pub population_binding: QueryHistoryPopulationBinding,
    /// Source-owned native wait meaning frozen with this capture. None establishes neither a vocabulary nor zero waits.
    pub waits: Option<QueryWaitSemantics>,
    /// The sums of the statements without a measurement, if the interval had too many of them to list them all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<RestOfPopulation>>", optional)]
    pub unlisted: Vec<RestOfPopulation>,
    /// Dimensions required on every native measurement, with the admissible values observed by the source.
    pub dimensions: BTreeMap<String, Vec<String>>,
    /// Native audit facts and the reserved, source-declared definition mode.
    pub native_properties: BTreeMap<String, String>,
}

impl QueryHistoryDescription {
    /// Bind independent definition delivery to the immutable capture, including any interrupted retries.
    pub const DEFINITION_MODE: &'static str = "culprit.definition-mode";
    pub const VERSIONED_DEFINITIONS: &'static str = "versioned-v1";

    pub fn uses_versioned_definitions(&self) -> bool {
        self.native_properties.get(Self::DEFINITION_MODE).is_some_and(|mode| mode == Self::VERSIONED_DEFINITIONS)
    }

    pub fn is_valid(&self) -> bool {
        valid_key(&self.interval.native_id)
            && self.query_ids.is_valid()
            && self
                .acquisition_owner
                .as_ref()
                .is_none_or(|owner| owner.names_its_database() && owner.database_writable.is_some())
            && self.population_binding.is_valid(self.population_catalog.as_ref(), &self.dimensions)
            && self.population_catalog.as_ref().is_none_or(|catalog| {
                catalog.membership.matches_window(Some(&self.interval.from), Some(&self.interval.until))
            })
            && self.waits.as_ref().is_none_or(QueryWaitSemantics::is_valid)
            && self.has_valid_unlisted()
            && self.dimensions.len() <= MAX_NATIVE_QUALIFIERS
            && native_properties_valid(&self.native_properties)
            && (!self.native_properties.contains_key(Self::DEFINITION_MODE) || self.uses_versioned_definitions())
            && self.dimensions.iter().all(|(name, values)| {
                let unique = values.iter().collect::<BTreeSet<_>>();
                valid_key(name)
                    && !values.is_empty()
                    && values.len() <= MAX_QUERY_HISTORY_DIMENSION_VALUES
                    && unique.len() == values.len()
                    && values.iter().all(|value| valid_key(value))
            })
    }
}

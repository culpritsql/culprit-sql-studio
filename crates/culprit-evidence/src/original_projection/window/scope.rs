use super::invalid;
use culprit_model::{
    Digest, Result,
    derived_diagnosis::{CollectedQueryInput, CollectedQueryPopulation},
    ledger::{LastingQueryId, LastingQueryIds},
    locate_error,
    runtime_measurement::{NativeMeasurementKey, StatementReferences},
};
use culprit_protocol::{CollectionTarget, QueryHistoryDescription, SourcePartition};

/// The captured namespace of a native history interval. No connection alias or
/// observation clock can establish membership in a query group.
#[derive(Clone, Copy)]
pub struct QuerySource<'a> {
    pub target: &'a CollectionTarget,
    pub partition: &'a SourcePartition,
    pub name: &'a str,
    pub history: &'a QueryHistoryDescription,
}

impl QuerySource<'_> {
    /// Only a stable database incarnation or a fully qualified local epoch can
    /// authorize merging observations under the same captured name.
    pub fn qualified(self) -> bool {
        self.partition.identifies_database(self.target)
    }

    pub fn qualifies_population(self, population: &CollectedQueryPopulation) -> bool {
        self.qualified() && *population != CollectedQueryPopulation::Unknown
    }

    pub(super) fn scoped_id(&self, domain: &str, identity: &impl serde::Serialize) -> Result<String> {
        if !self.partition.is_valid_for(self.target) {
            return Err(locate_error!(invalid()));
        }
        self.partition.scoped_id(domain, self.target, self.name, identity)
    }

    pub(super) fn window_key(
        &self,
        population: &CollectedQueryPopulation,
        references: &StatementReferences,
        key: &NativeMeasurementKey,
    ) -> Result<String> {
        match &key.cohort {
            Some(cohort) => self.scoped_id("collected-window-cohort-v1", &(population, &references.query, cohort)),
            None => self.scoped_id("collected-window-query-v1", &(population, references, &key.native.qualifiers)),
        }
    }

    pub(super) fn query_key(
        &self,
        population: &CollectedQueryPopulation,
        input: &CollectedQueryInput,
    ) -> Result<String> {
        let first = Self::representative(input)?;
        self.window_key(population, &input.references, first)
    }

    /// What names these queries in every interval, and not only in the one that they were read in.
    pub fn lasting_ids(
        self,
        population: &CollectedQueryPopulation,
        inputs: &[CollectedQueryInput],
    ) -> Result<LastingQueryIds> {
        let of = |input: &CollectedQueryInput| {
            let id = Digest::parse(&self.query_key(population, input)?)?;
            Ok((input.query_id.clone(), LastingQueryId(id)))
        };
        inputs.iter().map(of).collect()
    }

    /// The common key can omit a plan only for true cohort members.
    pub(super) fn representative(input: &CollectedQueryInput) -> Result<&NativeMeasurementKey> {
        let first = input.measurements.first().ok_or_else(|| locate_error!(invalid()))?;
        if input.measurements.iter().any(|key| {
            key.cohort != first.cohort
                || key.references.query != input.references.query
                || (first.cohort.is_none()
                    && (key.native.qualifiers != first.native.qualifiers || key.references != input.references))
        }) {
            return Err(locate_error!(invalid()));
        }
        Ok(first)
    }

    pub(super) fn group_key(
        &self,
        key: &NativeMeasurementKey,
        population: &CollectedQueryPopulation,
    ) -> Result<String> {
        let interval = &self.history.interval;
        match &key.cohort {
            Some(cohort) => {
                self.scoped_id("collected-query-cohort-v2", &(interval, population, &key.references.query, cohort))
            }
            None => self.scoped_id(
                "collected-query-group-v3",
                &(interval, population, &key.references, &key.native.qualifiers),
            ),
        }
    }

    pub(super) fn plan_key(&self, references: &StatementReferences) -> Result<String> {
        self.scoped_id("collected-runtime-plan-v1", references)
    }
}

#[cfg(test)]
mod tests;

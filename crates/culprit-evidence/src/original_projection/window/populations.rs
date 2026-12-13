//! Select execution populations from the authenticated native declaration. A wait or
//! runtime row belongs to its source-bound population independent of the query cohort.
use super::invalid;
use culprit_model::{
    Result,
    derived_diagnosis::CollectedQueryPopulation,
    identity::NativeIdentity,
    locate_error,
    runtime_measurement::{NativeMeasurementKey, RuntimeMeasurement, WaitMeasurement},
};
use culprit_protocol::{
    ExportedRecord, QueryExecutionPopulation, QueryHistoryDescription, QueryHistoryPopulationBinding,
};
use std::collections::BTreeMap;

pub struct NativeRows<'a, Row, Pages> {
    pub population: CollectedQueryPopulation,
    pub runtime: Vec<(&'a ExportedRecord<Row>, &'a RuntimeMeasurement<Pages>)>,
    pub waits: Vec<(&'a ExportedRecord<Row>, &'a WaitMeasurement)>,
}

pub struct PopulationIndex<'a, Row, Pages> {
    binding: &'a QueryHistoryPopulationBinding,
    populations: BTreeMap<Option<&'a NativeIdentity>, NativeRows<'a, Row, Pages>>,
}

impl<'a, Row, Pages> PopulationIndex<'a, Row, Pages> {
    pub fn new(history: &'a QueryHistoryDescription, requested: Option<&NativeIdentity>) -> Result<Self> {
        if !history.is_valid() {
            return Err(locate_error!(invalid()));
        }
        if requested.is_some_and(|population| !population.is_valid()) {
            return Err(locate_error!(culprit_model::error::Error::invalid(culprit_model::t!(
                "engine.changes.population_invalid"
            ))));
        }
        let mut populations = BTreeMap::new();
        let mut include = |key: Option<&'a NativeIdentity>, population| {
            populations.insert(key, NativeRows { population, runtime: Vec::new(), waits: Vec::new() });
        };
        match &history.population_binding {
            QueryHistoryPopulationBinding::Unknown if requested.is_none() => {
                include(None, CollectedQueryPopulation::Unknown)
            }
            QueryHistoryPopulationBinding::Unpartitioned if requested.is_none() => {
                include(None, CollectedQueryPopulation::Unpartitioned)
            }
            QueryHistoryPopulationBinding::Dimensions { .. } => {
                let catalog = history.population_catalog.as_ref().ok_or_else(|| locate_error!(invalid()))?;
                for population in &catalog.populations {
                    if requested.is_none_or(|selected| selected == &population.identity) {
                        include(
                            Some(&population.identity),
                            CollectedQueryPopulation::Population { identity: population.identity.clone() },
                        );
                    }
                }
                if catalog.populations.is_empty() && requested.is_none() {
                    include(None, CollectedQueryPopulation::Unknown);
                }
            }
            _ => return Err(unavailable()),
        }
        if populations.is_empty() {
            return Err(unavailable());
        }
        Ok(Self { binding: &history.population_binding, populations })
    }

    pub fn populations(&self) -> impl Iterator<Item = &NativeRows<'a, Row, Pages>> {
        self.populations.values()
    }

    pub fn rows(&self, population: &CollectedQueryPopulation) -> Result<&NativeRows<'a, Row, Pages>> {
        let key = match population {
            CollectedQueryPopulation::Unknown | CollectedQueryPopulation::Unpartitioned => None,
            CollectedQueryPopulation::Population { identity } => Some(identity),
        };
        self.populations.get(&key).filter(|rows| &rows.population == population).ok_or_else(|| locate_error!(invalid()))
    }

    fn destination(&mut self, key: &NativeMeasurementKey) -> Result<Option<&mut NativeRows<'a, Row, Pages>>> {
        // Only declared dimensions select execution membership. Unbound qualifiers stay
        // intact for the subsequent cohort and plan joins.
        let selected = match self.binding.resolve(&key.native.qualifiers)? {
            QueryExecutionPopulation::Unknown => return Ok(None),
            QueryExecutionPopulation::Unpartitioned => None,
            QueryExecutionPopulation::Population(identity) => Some(identity),
        };
        Ok(self.populations.get_mut(&selected))
    }

    pub fn runtime(&mut self, record: &'a ExportedRecord<Row>, runtime: &'a RuntimeMeasurement<Pages>) -> Result<()> {
        if let Some(rows) = self.destination(&runtime.key)? {
            rows.runtime.push((record, runtime));
        }
        Ok(())
    }

    pub fn wait(&mut self, record: &'a ExportedRecord<Row>, wait: &'a WaitMeasurement) -> Result<()> {
        if let Some(rows) = self.destination(&wait.key)? {
            rows.waits.push((record, wait));
        }
        Ok(())
    }
}

fn unavailable() -> culprit_model::error::Error {
    culprit_model::error::Error::new(
        culprit_model::error::ErrorCode::Unsupported,
        culprit_model::t!("model.workload.population_unavailable"),
    )
}

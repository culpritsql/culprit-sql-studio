//! A source with too many plans in one interval lists those with the most work. What the others did comes as one sum, so the
//! whole of the interval stays known, and nobody takes a statement that isn't listed for one that didn't run.
use super::{QueryExecutionPopulation, QueryHistoryDescription};
use culprit_model::workload::share::OmittedStatements;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

/// The statements of one execution population that have no measurement of their own.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct RestOfPopulation {
    /// Those that the measurements of this population have too. Empty where the history has only one.
    pub qualifiers: BTreeMap<String, String>,
    pub statements: OmittedStatements,
}

/// Its numbers come from a source or from JSON, and neither has one that isn't equal to itself.
impl Eq for RestOfPopulation {}

impl QueryHistoryDescription {
    /// What the statements of this population did of which the interval has no measurement.
    pub fn unlisted_of(&self, population: QueryExecutionPopulation<'_>) -> Option<&OmittedStatements> {
        let is_of_it = |one: &&RestOfPopulation| {
            self.population_binding.resolve(&one.qualifiers).is_ok_and(|resolved| resolved == population)
        };
        self.unlisted.iter().find(is_of_it).map(|one| &one.statements)
    }

    pub(super) fn has_valid_unlisted(&self) -> bool {
        let is_known = |one: &RestOfPopulation| {
            self.population_binding.resolve(&one.qualifiers).is_ok()
                && one
                    .qualifiers
                    .iter()
                    .all(|(name, value)| self.dimensions.get(name).is_none_or(|values| values.contains(value)))
        };
        // A history that doesn't know its populations yet only has the qualifiers to tell them apart.
        let is_same = |one: &RestOfPopulation, other: &RestOfPopulation| {
            one.qualifiers == other.qualifiers
                || self.population_binding.resolve(&one.qualifiers).is_ok_and(|population| {
                    population != QueryExecutionPopulation::Unknown
                        && self.population_binding.resolve(&other.qualifiers).is_ok_and(|other| other == population)
                })
        };
        let is_alone = |one: &RestOfPopulation| self.unlisted.iter().filter(|other| is_same(one, other)).count() == 1;
        self.unlisted.len() <= culprit_model::workload::MAX_RUNTIME_POPULATIONS
            && self.unlisted.iter().all(|one| {
                culprit_model::identity::native_properties_valid(&one.qualifiers)
                    && one.statements.is_valid()
                    && one.statements.is_sum_of_parts()
                    && is_known(one)
                    && is_alone(one)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::QueryHistoryPopulationBinding;
    use culprit_model::workload::family::RecordedWork;
    use serde_json::json;

    fn ran(calls: f64, elapsed_ms: f64) -> RecordedWork {
        RecordedWork { calls, elapsed_ms: Some(elapsed_ms), ..RecordedWork::nothing() }
    }

    fn rest(group: &str) -> RestOfPopulation {
        let mut statements = OmittedStatements::nothing();
        statements.add(&ran(700.0, 9_000.0), true);
        statements.add(&ran(200.0, 1_000.0), false);
        RestOfPopulation { qualifiers: [("group".into(), group.into())].into(), statements }
    }

    /// An hour of two populations, which are named by their group once the history knows them.
    fn hour(unlisted: Vec<RestOfPopulation>) -> QueryHistoryDescription {
        let hour: QueryHistoryDescription = serde_json::from_value(json!({
            "interval": { "native_id": "4", "from": "2026-01-08T03:00:00Z", "until": "2026-01-08T04:00:00Z" },
            "recording": { "kind": "throughout" },
            "query_ids": { "kind": "in-target" },
            "population_binding": { "kind": "unknown" },
            "waits": null,
            "dimensions": { "group": ["1", "2"] },
            "native_properties": {}
        }))
        .unwrap();
        QueryHistoryDescription { unlisted, ..hour }
    }

    #[test]
    fn an_hour_that_lists_everything_looks_as_it_did_before() {
        assert!(serde_json::to_value(hour(vec![])).unwrap().get("unlisted").is_none());
        let cut = hour(vec![rest("1"), rest("2")]);
        assert!(cut.is_valid());
        let wire = serde_json::to_value(&cut).unwrap();
        assert_eq!(serde_json::from_value::<QueryHistoryDescription>(wire).unwrap(), cut);
    }

    #[test]
    fn the_rest_belongs_to_one_population_and_no_part_of_it_did_more_than_the_whole() {
        let refused = |change: &dyn Fn(&mut RestOfPopulation)| {
            let mut first = rest("1");
            change(&mut first);
            !hour(vec![first, rest("2")]).is_valid()
        };
        assert!(!refused(&|_| ()));
        assert!(refused(&|one| one.qualifiers = rest("2").qualifiers), "two sums of one population");
        assert!(refused(&|one| one.qualifiers = rest("3").qualifiers), "no measurement can have this group");
        assert!(refused(&|one| one.statements.highest.elapsed_ms = Some(10_001.0)));
        assert!(refused(&|one| one.statements.unidentified.elapsed_ms = Some(10_001.0)));
        assert!(refused(&|one| one.statements.unidentified.calls = 901.0));
        assert!(refused(&|one| one.statements.statements = 0));
        let mut whole = hour(vec![rest("1"), rest("2")]);
        whole.population_binding = QueryHistoryPopulationBinding::Unpartitioned;
        assert!(!whole.has_valid_unlisted(), "a history with one population has one rest");
    }

    #[test]
    fn the_end_of_a_read_cannot_change_the_rest() {
        let begun = hour(vec![rest("1")]);
        assert!(begun.accepts_completion(&begun));
        assert!(!begun.accepts_completion(&hour(vec![])));
        assert!(!begun.accepts_completion(&hour(vec![rest("2")])));
        assert!(!hour(vec![]).accepts_completion(&begun));
    }
}

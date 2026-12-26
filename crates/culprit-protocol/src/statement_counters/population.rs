//! All statements that a server counted, next to a read that lists some or all of them.
use super::{StatementCounter, valid_totals};
use crate::SourcePartition;
use culprit_model::{
    Counter, MeasurementScope, ObservationBounds, ResetMarker, UtcInstant, runtime_measurement::MeasurementValue,
    time::valid_reset, workload::family::WorkExtent,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Without this record a read lists every statement. With it, the number says whether it does. A statement that isn't
/// listed is unknown then, not absent.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementPopulation {
    pub scope: MeasurementScope,
    pub observed_at: UtcInstant,
    /// When the server last set the counters of all statements to zero.
    pub reset: ResetMarker,
    /// How often the server had to remove statements to make room for others. None if it doesn't say.
    pub removals: Option<Counter>,
    pub statements: u32,
    /// The sums of their counters, with the listed ones. If there are more statements than a read may list, the server
    /// adds them up, and only the counters that decide what a read lists. Otherwise the collector adds up all of them.
    pub totals: Vec<StatementCounter>,
    /// None if nobody remembers an earlier read of the same counters.
    pub since: Option<StatementsSince>,
}

/// What the read says about the time since the one before. In between the server set nothing to zero, and it didn't
/// restart.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementsSince {
    /// When the read before was made.
    pub observed_at: UtcInstant,
    /// What the server said then.
    pub removals: Option<Counter>,
    /// The sums of all statements then.
    pub totals: Vec<StatementCounter>,
    /// How many statements aren't listed because nothing of them has run since then.
    pub unchanged: u32,
    pub unlisted: UnlistedStatements,
    /// The same for the statements that ran within others. The server counts their work in the statements that called
    /// them too, so it's a sum of its own.
    pub nested: UnlistedStatements,
}

/// The statements that have run since the read before and aren't listed, because others did more. On a server with more
/// statements than a read may list, the ones that the read couldn't look at aren't counted here.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct UnlistedStatements {
    pub statements: u32,
    /// How many of them have nothing to compare with: they're new, they started again, or the read before had left them
    /// out.
    pub without_earlier: u32,
    /// Their work since then. The server doesn't give these numbers. The collector takes the difference of each statement
    /// and adds them up.
    pub totals: Vec<StatementCounter>,
    /// For each of these counters, the most that one statement did. If the server counts it apart for each user, all of
    /// them together. Two counters can be from two statements.
    pub highest: Vec<StatementCounter>,
    /// At least this much if a statement may have lost a part of its work, or if nobody knows which part of it is new. Then
    /// one of them can also have done more than the highest.
    pub extent: WorkExtent,
}

impl StatementPopulation {
    /// A read has one of these records at most.
    pub const KEY: &str = "population";

    pub fn is_valid(&self) -> bool {
        self.statements > 0
            && matches!(self.scope, MeasurementScope::Database | MeasurementScope::Node)
            && valid_reset(&self.reset)
            && !self.totals.is_empty()
            && valid_totals(&self.totals)
            && self.since.as_ref().is_none_or(|since| since.is_valid(&self.observed_at))
    }

    pub fn matches_partition(&self, partition: &SourcePartition, owner_qualified: bool) -> bool {
        match self.scope {
            MeasurementScope::Database => true,
            MeasurementScope::Node => {
                owner_qualified
                    && matches!(partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
            }
            _ => false,
        }
    }
}

impl StatementsSince {
    fn is_valid(&self, until: &UtcInstant) -> bool {
        ObservationBounds::new(self.observed_at.as_str(), until.as_str())
            .is_some_and(|bounds| bounds.has_positive_duration())
            && self.unlisted.is_valid()
            && self.nested.is_valid()
            && !self.totals.is_empty()
            && valid_totals(&self.totals)
    }
}

impl UnlistedStatements {
    pub fn none() -> Self {
        Self { statements: 0, without_earlier: 0, totals: vec![], highest: vec![], extent: WorkExtent::Exact }
    }

    fn is_valid(&self) -> bool {
        let Self { statements, without_earlier, totals, highest, extent: _ } = self;
        without_earlier <= statements
            && (*statements > 0 || totals.is_empty())
            && valid_totals(totals)
            && valid_totals(highest)
            && totals.len() == highest.len()
            && totals
                .iter()
                .zip(highest)
                .all(|(all, one)| (&all.key, all.unit) == (&one.key, one.unit) && holds(all, one))
    }
}

/// One statement of a sum can't have done more than all of them.
fn holds(all: &StatementCounter, one: &StatementCounter) -> bool {
    match (&all.total, &one.total) {
        (MeasurementValue::Integer(all), MeasurementValue::Integer(one)) => one <= all,
        (MeasurementValue::Real(all), MeasurementValue::Real(one)) => one <= all,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit};

    fn calls(value: u64) -> Vec<StatementCounter> {
        let (key, unit) = (RuntimeMetricKey::Executions, RuntimeMetricUnit::Count);
        vec![StatementCounter { key, unit, total: MeasurementValue::count(value) }]
    }

    fn population() -> StatementPopulation {
        StatementPopulation {
            scope: MeasurementScope::Database,
            observed_at: UtcInstant::parse("2026-10-11T12:05:00Z").unwrap(),
            reset: ResetMarker::At("2026-10-01T00:00:00Z".into()),
            removals: Some(Counter::new(4)),
            statements: 700,
            totals: calls(9_000),
            since: Some(StatementsSince {
                observed_at: UtcInstant::parse("2026-10-11T12:00:00Z").unwrap(),
                removals: Some(Counter::new(4)),
                totals: calls(8_000),
                unchanged: 20,
                unlisted: UnlistedStatements {
                    statements: 80,
                    without_earlier: 3,
                    totals: calls(120),
                    highest: calls(30),
                    extent: WorkExtent::Exact,
                },
                nested: UnlistedStatements {
                    statements: 5,
                    totals: calls(9),
                    highest: calls(9),
                    ..UnlistedStatements::none()
                },
            }),
        }
    }

    #[test]
    fn a_read_compares_itself_only_with_an_earlier_one_and_counts_the_unlisted_ones() {
        let valid = |change: fn(&mut StatementsSince)| {
            let mut population = population();
            change(population.since.as_mut().unwrap());
            population.is_valid()
        };
        assert!(valid(|_| ()));
        assert!(valid(|since| since.unlisted.without_earlier = 80));
        assert!(!valid(|since| since.unlisted.without_earlier = 81));
        assert!(valid(|since| since.unlisted = UnlistedStatements::none()));
        assert!(!valid(|since| since.unlisted.statements = 0), "nobody did this work");
        assert!(!valid(|since| since.nested.statements = 0), "nor this");
        assert!(!valid(|since| since.unlisted.totals.extend(calls(1))), "the same counter twice");
        assert!(valid(|since| since.unlisted.highest = calls(120)), "the others did nothing that this counter counts");
        assert!(!valid(|since| since.unlisted.highest = calls(121)), "more than all of them together");
        assert!(!valid(|since| since.unlisted.highest.clear()));
        assert!(!valid(|since| since.unlisted.highest[0].key = RuntimeMetricKey::Rows));
        assert!(!valid(|since| since.unlisted.highest[0].total = MeasurementValue::Real(30.0)));
        fn took(since: &mut StatementsSince, all: f64, one: f64) {
            let time = |ms| StatementCounter {
                key: RuntimeMetricKey::Duration,
                unit: RuntimeMetricUnit::Milliseconds,
                total: MeasurementValue::Real(ms),
            };
            since.unlisted.totals.push(time(all));
            since.unlisted.highest.push(time(one));
        }
        assert!(valid(|since| took(since, 40.5, 40.5)));
        assert!(!valid(|since| took(since, 40.5, 40.6)));
        assert!(!valid(|since| since.totals.extend(calls(1))));
        assert!(!valid(|since| since.totals.clear()), "the read before had the sums as well");
        assert!(!valid(|since| since.observed_at = UtcInstant::parse("2026-10-11T12:05:00Z").unwrap()));
        assert!(StatementPopulation { since: None, ..population() }.is_valid());
        assert!(!StatementPopulation { totals: vec![], ..population() }.is_valid());
        assert!(!StatementPopulation { statements: 0, ..population() }.is_valid());
    }
}

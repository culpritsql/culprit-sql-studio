//! One measured write cost for a new index on the observed table.
use crate::counter_period::{CounterPeriod, CounterWindow};
use culprit_model::{
    catalog::{IndexStat, TableStat},
    format, key, t,
};

/// The table writes behind an index's cost. The decision retains the measured period and
/// distinguishes a complete zero, a possible reset, and a counter too young to infer absence.
pub struct IndexWriteCost {
    table: String,
    period: CounterPeriod,
    observation: WriteCostObservation,
    /// Absent where the sentence can't say "a day" either.
    daily: Option<f64>,
}

enum WriteCostObservation {
    NoWrites,
    PossiblyReset,
    ShortWindow(f64),
    Writes { total: f64, days: f64, measured_per_day: bool },
}

impl IndexWriteCost {
    pub fn measure<'a>(
        schema: &str,
        table: &str,
        reading: CounterWindow,
        covers_week: bool,
        observed: Option<&TableStat>,
        indexes: impl Iterator<Item = &'a IndexStat>,
        taken_at: &str,
    ) -> Option<Self> {
        let matching = indexes.filter(|i| i.schema.eq_ignore_ascii_case(schema) && i.table.eq_ignore_ascii_case(table));
        let row =
            observed.filter(|row| row.schema.eq_ignore_ascii_case(schema) && row.name.eq_ignore_ascii_case(table));
        let reading = reading.of_table(row, taken_at);
        let days = reading.days?;
        let writes = super::table_write_total(row, matching)?;
        let CounterWindow { period, may_have_reset, say_per_day: measured_per_day, .. } = reading;
        let observation = if writes <= 0.0 && covers_week {
            WriteCostObservation::NoWrites
        } else if writes <= 0.0 && may_have_reset {
            WriteCostObservation::PossiblyReset
        } else if writes <= 0.0 {
            WriteCostObservation::ShortWindow(days)
        } else {
            WriteCostObservation::Writes { total: writes, days, measured_per_day }
        };
        Some(Self { table: format!("{schema}.{table}"), period, observation, daily: reading.per_day(writes) })
    }

    /// The displayed period and the numeric projection use the same counters.
    pub fn advice(cost: Option<&Self>) -> (Option<f64>, Option<String>) {
        match cost {
            Some(cost) => (cost.daily, Some(cost.for_new_index())),
            None => (None, None),
        }
    }

    pub fn for_new_index(&self) -> String {
        self.word(&t!("common.write_cost.this_index"))
    }

    pub fn word(&self, index: &str) -> String {
        let name = &self.table;
        match self.observation {
            WriteCostObservation::NoWrites => {
                let since = self.period.say();
                t!("common.write_cost.none", table = name, since = since, index = index)
            }
            WriteCostObservation::PossiblyReset => {
                t!("common.write_cost.none_maybe_reset", table = name, index = index)
            }
            WriteCostObservation::ShortWindow(days) => t!(
                "common.write_cost.none_too_short",
                table = name,
                span = format::duration(days * 86_400_000.0),
                index = index
            ),
            WriteCostObservation::Writes { total, days, measured_per_day } => t!(
                "common.write_cost.some",
                table = name,
                how_many = self.period.how_many(total, days, key!("common.noun.write"), measured_per_day),
                index = index
            ),
        }
    }
}

#[cfg(test)]
mod tests;

use super::*;
pub const WHAT_CHANGED_COMMAND: &str = "culprit changes <connection> --since <ship time>";

/// The table writes behind an index's cost. The decision retains the measured period and
/// distinguishes a complete zero, a possible reset, and a counter too young to infer absence.
pub struct IndexWriteCost {
    table: String,
    period: CounterPeriod,
    observation: WriteCostObservation,
}

enum WriteCostObservation {
    NoWrites,
    PossiblyReset,
    ShortWindow(f64),
    Writes { total: f64, days: f64, measured_per_day: bool },
}

impl IndexWriteCost {
    pub fn observed(
        table: String,
        period: CounterPeriod,
        writes: f64,
        days: f64,
        watched_a_week: bool,
        may_have_reset: bool,
        measured_per_day: bool,
    ) -> Self {
        let observation = if writes <= 0.0 && watched_a_week {
            WriteCostObservation::NoWrites
        } else if writes <= 0.0 && may_have_reset {
            WriteCostObservation::PossiblyReset
        } else if writes <= 0.0 {
            WriteCostObservation::ShortWindow(days)
        } else {
            WriteCostObservation::Writes { total: writes, days, measured_per_day }
        };
        Self { table, period, observation }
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

pub struct BetweenScans(Option<Message>);

impl BetweenScans {
    pub fn new(source: Option<Message>) -> Self {
        Self(source)
    }

    pub fn applies(&self) -> bool {
        self.0.is_some()
    }

    pub fn verify(&self, queries: &str, between: &str) -> Option<String> {
        let source = self.0.as_ref()?.render();
        Some(
            [
                t!("queries.verify.running_totals", source = source, queries = queries),
                t!("queries.verify.what_changed", command = WHAT_CHANGED_COMMAND, between = between),
            ]
            .join(" "),
        )
    }
}

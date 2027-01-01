//! What two readings of growing counters say about the work between them.
//!
//! A source can drop an entry between two readings and start it again at zero. What the entry had counted until then is
//! lost, so the rest is too small, but never too large. Such work is at least this much.
use culprit_model::{
    runtime_measurement::{MeasurementValue, StatementCounter},
    workload::family::WorkExtent,
};

/// What the earlier reading says about an entry of the later one, with the totals that it had then.
#[derive(Clone, Copy, Debug)]
pub enum EarlierReading<'a> {
    /// It had this entry, and the entry has counted on since.
    Continued(&'a [StatementCounter]),
    /// It had an entry for the same thing, and the source doesn't record since when it has counted the entry. It can have
    /// started this one again only if it has removed entries since.
    StartNotRecorded { earlier: &'a [StatementCounter], removed_since: bool },
    /// It had an entry for the same thing, but the source has started it again since.
    Restarted,
    /// It had no entry for this, so everything was counted since. If the source has removed entries since, one for this
    /// can have been among them.
    NoEntry { removed_since: bool },
    /// It doesn't say, for example because it had left entries out.
    Unknown,
}

/// The work of one entry between two readings.
#[derive(Clone, Debug, PartialEq)]
pub struct CounterGrowth {
    /// Whether the totals are the later ones without the earlier ones. Otherwise they are the later ones alone.
    pub continues: bool,
    pub extent: WorkExtent,
    pub totals: Vec<StatementCounter>,
}

impl EarlierReading<'_> {
    /// `None` when the readings don't say how much work it was, or contradict each other.
    pub fn growth(self, later: &[StatementCounter]) -> Option<CounterGrowth> {
        let started_since = |extent| Some(CounterGrowth { continues: false, extent, totals: later.to_vec() });
        let (earlier, extent) = match self {
            Self::Continued(earlier) | Self::StartNotRecorded { earlier, removed_since: false } => {
                (earlier, WorkExtent::Exact)
            }
            Self::StartNotRecorded { earlier, removed_since: true } => (earlier, WorkExtent::AtLeast),
            Self::NoEntry { removed_since: false } => return started_since(WorkExtent::Exact),
            Self::NoEntry { removed_since: true } | Self::Restarted => return started_since(WorkExtent::AtLeast),
            Self::Unknown => return None,
        };
        match differences(earlier, later)? {
            Differences::Grew(totals) => Some(CounterGrowth { continues: true, extent, totals }),
            // Only a new start makes a counter smaller. An entry with the start that it had before can't have had one.
            Differences::Fell if matches!(self, Self::Continued(_)) => None,
            Differences::Fell => started_since(WorkExtent::AtLeast),
        }
    }
}

enum Differences {
    Grew(Vec<StatementCounter>),
    /// At least one counter is smaller than before. The others may have passed their old numbers again.
    Fell,
}

/// A counter that only one reading has stays out, because nobody knows how much of it is new. `None` when two values
/// can't be compared.
fn differences(earlier: &[StatementCounter], later: &[StatementCounter]) -> Option<Differences> {
    let mut grew = Vec::with_capacity(later.len());
    let mut fell = false;
    for counter in later {
        let Some(before) = earlier.iter().find(|before| before.key == counter.key) else { continue };
        let total = match (&before.total, &counter.total) {
            _ if before.unit != counter.unit => return None,
            (MeasurementValue::Integer(before), MeasurementValue::Integer(after)) => {
                after.get().checked_sub(before.get()).map(MeasurementValue::count)
            }
            (MeasurementValue::Real(before), MeasurementValue::Real(after))
                if before.is_finite() && after.is_finite() =>
            {
                (after >= before).then(|| MeasurementValue::Real(after - before))
            }
            _ => return None,
        };
        match total {
            Some(total) => grew.push(StatementCounter { key: counter.key.clone(), unit: counter.unit, total }),
            None => fell = true,
        }
    }
    Some(if fell { Differences::Fell } else { Differences::Grew(grew) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use EarlierReading::*;
    use culprit_model::runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit};

    fn totals(calls: u64, ms: f64) -> Vec<StatementCounter> {
        vec![
            StatementCounter {
                key: RuntimeMetricKey::Executions,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(calls),
            },
            StatementCounter {
                key: RuntimeMetricKey::Duration,
                unit: RuntimeMetricUnit::Milliseconds,
                total: MeasurementValue::Real(ms),
            },
        ]
    }

    fn growth(continues: bool, extent: WorkExtent, totals: Vec<StatementCounter>) -> Option<CounterGrowth> {
        Some(CounterGrowth { continues, extent, totals })
    }

    #[test]
    fn the_work_is_exact_only_if_the_source_can_have_lost_none_of_it() {
        let (before, after) = (totals(10, 100.5), totals(25, 160.5));
        assert_eq!(Continued(&before).growth(&after), growth(true, WorkExtent::Exact, totals(15, 60.0)));
        for (removed_since, extent) in [(false, WorkExtent::Exact), (true, WorkExtent::AtLeast)] {
            let reading = StartNotRecorded { earlier: &before, removed_since };
            assert_eq!(reading.growth(&after), growth(true, extent, totals(15, 60.0)), "{removed_since}");
        }
        for (reading, extent) in [
            (NoEntry { removed_since: false }, WorkExtent::Exact),
            (NoEntry { removed_since: true }, WorkExtent::AtLeast),
            (Restarted, WorkExtent::AtLeast),
        ] {
            assert_eq!(reading.growth(&after), growth(false, extent, after.clone()), "{reading:?}");
        }
        assert_eq!(Unknown.growth(&after), None);
        assert_eq!(
            Continued(&before).growth(&before),
            growth(true, WorkExtent::Exact, totals(0, 0.0)),
            "it didn't run"
        );
    }

    #[test]
    fn a_counter_that_fell_shows_a_new_start_even_if_the_others_grew() {
        let before = totals(10, 100.0);
        for fallen in [totals(9, 160.0), totals(25, 99.5), totals(0, 0.0)] {
            let since = growth(false, WorkExtent::AtLeast, fallen.clone());
            for removed_since in [false, true] {
                assert_eq!(StartNotRecorded { earlier: &before, removed_since }.growth(&fallen), since);
            }
            assert_eq!(Continued(&before).growth(&fallen), None, "an entry that has counted on can't fall");
        }
    }

    #[test]
    fn a_counter_without_an_earlier_value_and_one_that_changed_its_meaning_give_no_difference() {
        let (before, after) = (totals(10, 100.0), totals(25, 160.0));
        let calls = growth(true, WorkExtent::Exact, totals(15, 0.0)[..1].to_vec());
        assert_eq!(Continued(&before[..1]).growth(&after), calls);
        assert_eq!(Continued(&before).growth(&after[..1]), calls);

        let changed = |change: fn(&mut StatementCounter)| {
            let mut after = after.clone();
            change(&mut after[1]);
            StartNotRecorded { earlier: &before, removed_since: false }.growth(&after)
        };
        assert_eq!(changed(|time| time.unit = RuntimeMetricUnit::Seconds), None);
        assert_eq!(changed(|time| time.total = MeasurementValue::count(160)), None);
        assert_eq!(changed(|time| time.total = MeasurementValue::Real(f64::INFINITY)), None);
    }
}

//! Usage counters with the start that a real reader gives them.
use culprit_model::{CountedFrom, CounterStart, UtcInstant};

/// The start of a table's counters that have run for these hours, as a server with this proof says it.
pub fn counted_for(hours: f64, taken_at: &str, proof: CounterStart) -> Option<CountedFrom> {
    let taken_at = UtcInstant::parse(taken_at).expect("the time of a scan");
    let at = UtcInstant::from_millis(taken_at.millis() - (hours * 3_600_000.0) as i64).expect("a time before the scan");
    Some(CountedFrom { at, proof })
}

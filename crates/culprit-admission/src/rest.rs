//! How long a source rests after a read, from what the read cost there.
//!
//! Nobody asks a source again before that, so a read that gets slow on a busy server is asked for less often there.
use culprit_protocol::{RestReason, read_metrics::ReadCost};
use std::time::Duration;

const STATEMENT_CHARGE: Duration = Duration::from_millis(100);
const BYTES_PER_SECOND_OF_REST: u64 = 8 * 1024 * 1024;
const CPU_MS_PER_SECOND_OF_REST: u64 = 20;
const LOGICAL_READS_PER_SECOND_OF_REST: u64 = 5_000;

/// The longest rest that a read asks for, and what asks for it. The caller knows its own shortest and longest one.
pub fn rest_after(elapsed: Duration, cost: ReadCost) -> (Duration, RestReason) {
    let delay =
        |amount: Option<u64>, rate| amount.map_or(Duration::ZERO, |amount| Duration::from_secs(amount.div_ceil(rate)));
    [
        (STATEMENT_CHARGE.saturating_mul(cost.statements), RestReason::Statements),
        (delay(cost.bytes, BYTES_PER_SECOND_OF_REST), RestReason::Bytes),
        (delay(cost.cpu_ms, CPU_MS_PER_SECOND_OF_REST), RestReason::Cpu),
        (delay(cost.logical_reads, LOGICAL_READS_PER_SECOND_OF_REST), RestReason::LogicalReads),
    ]
    .into_iter()
    .fold((elapsed, RestReason::Duration), |most, next| if next.0 > most.0 { next } else { most })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_most_expensive_part_of_a_read_decides_how_long_its_source_rests() {
        let took = Duration::from_millis(400);
        assert_eq!(rest_after(took, ReadCost::default()), (took, RestReason::Duration), "nothing else is known");
        let busy = ReadCost { cpu_ms: Some(400), ..Default::default() };
        assert_eq!(
            rest_after(took, busy),
            (Duration::from_secs(20), RestReason::Cpu),
            "fifty times its processor time"
        );
        let chatty = ReadCost { statements: 9, cpu_ms: Some(0), ..Default::default() };
        assert_eq!(rest_after(took, chatty), (Duration::from_millis(900), RestReason::Statements));
        let wide = ReadCost { bytes: Some(17 * 1024 * 1024), logical_reads: Some(5_000), ..Default::default() };
        assert_eq!(rest_after(took, wide), (Duration::from_secs(3), RestReason::Bytes));
        let deep = ReadCost { logical_reads: Some(20_001), ..wide };
        assert_eq!(rest_after(took, deep), (Duration::from_secs(5), RestReason::LogicalReads));
    }
}

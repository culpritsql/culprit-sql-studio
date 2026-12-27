//! How often a table was read in full, and when that is worth a look.
use culprit_model::catalog::TableStat;

/// Rows read without an index a day. The demo servers took 0.2 to 1.2 seconds for a million of them, so this many are 20
/// seconds to 2 minutes of work a day, and fewer rarely deserve an index. Tables with a planted problem were read at 7 to
/// 260 times this rate, and a price list that took 0.1% of the database's time at less than a tenth of it.
const MANY_ROWS: f64 = 100_000_000.0;

/// Between this and [`MANY_ROWS`], a table counts only if the statements shown to read it take at least a minute a day.
const FEW_ROWS: f64 = 5_000_000.0;

/// Full-table reads and rows read without an index since the counters started, and the days that covers. A full read
/// is the table's rows read once: PostgreSQL's `seq_scan` counts a scan once for every process that runs it (each
/// parallel worker and the leader) and again on every rescan, and counts a scan a LIMIT stopped early as a whole one,
/// so the rows it read, divided by the table's rows, is the count to say when it is lower.
pub fn full_scans_measured(
    rows: Option<f64>,
    scans: Option<f64>,
    scanned: Option<f64>,
    days: Option<f64>,
) -> Option<(f64, f64, f64)> {
    let days = days?;
    let rows = rows.filter(|r| *r >= 50_000.0)?;
    let scanned = scanned?;
    let full_reads = (scanned / rows).round();
    let scans = scans.map_or(full_reads, |n| n.min(full_reads));
    Some((scans, scanned, days))
}

/// What the full reads of a table say before anybody looks at the statements behind them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FullReadWeight {
    /// Too few to matter, whoever does them.
    Little,
    /// They matter if their statements take long enough.
    UpToTheirStatements,
    /// Worth a look, whoever does them.
    Much,
}

/// `scans` and `rows_read` are those of one day.
pub fn weight_of_full_reads(scans: f64, rows_read: f64) -> FullReadWeight {
    if scans < 50.0 || rows_read < FEW_ROWS {
        FullReadWeight::Little
    } else if rows_read < MANY_ROWS {
        FullReadWeight::UpToTheirStatements
    } else {
        FullReadWeight::Much
    }
}

/// Whether only the time of its statements can say if the full reads of this table matter. A part of a table is judged
/// with the whole one.
pub fn up_to_its_statements(table: &TableStat, taken_at: &str) -> bool {
    let days = crate::settings::table_counter_days(table, taken_at);
    let measured = full_scans_measured(table.rows, table.seq_scans, table.seq_rows_read, days);
    table.partition_of.is_none()
        && measured.is_some_and(|(scans, rows, days)| {
            weight_of_full_reads(scans / days, rows / days) == FullReadWeight::UpToTheirStatements
        })
}

#[cfg(test)]
mod tests {
    use super::{FullReadWeight::*, weight_of_full_reads};

    #[test]
    fn daily_full_reads_need_enough_scans_and_enough_rows() {
        assert_eq!(weight_of_full_reads(49.0, 100_000_000.0), Little);
        assert_eq!(weight_of_full_reads(50.0, 4_999_999.0), Little);
        assert_eq!(weight_of_full_reads(50.0, 5_000_000.0), UpToTheirStatements);
        assert_eq!(weight_of_full_reads(50.0, 100_000_000.0), Much);
    }
}

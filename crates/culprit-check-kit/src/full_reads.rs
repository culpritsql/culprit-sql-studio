//! How often a table was read in full, and when that is worth a look.

/// Rows read without an index a day. The demo servers took 0.2 to 1.2 seconds for a million of them, so this many are 20
/// seconds to 2 minutes of work a day, and fewer rarely deserve an index. Tables with a planted problem were read at 7 to
/// 260 times this rate, and a price list that took 0.1% of the database's time at less than a tenth of it.
pub const MANY_ROWS: f64 = 100_000_000.0;

/// Between this and [`MANY_ROWS`], a table counts only if the statements shown to read it take at least a minute a day.
pub const FEW_ROWS: f64 = 5_000_000.0;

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

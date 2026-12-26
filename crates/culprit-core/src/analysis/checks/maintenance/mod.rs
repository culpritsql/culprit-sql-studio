//! Maintenance checks that Core still lists itself: statistics gone stale, and heaps. The engines list the others.

pub(crate) use crate::Finding;

pub(crate) mod stale_stats;
#[cfg(test)]
mod words;

pub(crate) use crate::analysis::checks::mssql::heap_table::HeapTableCheck;
pub(crate) use stale_stats::StaleStatsCheck;
#[cfg(test)]
pub(crate) use stale_stats::stale_stats;

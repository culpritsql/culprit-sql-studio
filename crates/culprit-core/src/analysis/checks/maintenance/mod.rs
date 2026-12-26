//! The maintenance check that every engine shares: statistics gone stale. The engines list the others.

pub(crate) use crate::Finding;

pub(crate) mod stale_stats;
#[cfg(test)]
mod words;

pub(crate) use stale_stats::StaleStatsCheck;
#[cfg(test)]
pub(crate) use stale_stats::stale_stats;

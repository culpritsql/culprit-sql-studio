//! ClickHouse declarations and interpretation. The host owns transport and session settlement.

#[cfg(test)]
mod bindings;

pub use check_list::ClickhouseCheck;
pub use culprit_clickhouse_portable::ID;

pub mod analysis_policy;
mod check_list;
pub mod disk_space;
pub mod evidence;
pub mod guidance;
pub mod health;
pub mod lost_read;
pub mod own_rows;
pub mod own_scans;
mod questions;
pub mod reads;
pub mod sql_lint;
pub mod wait_policy;
pub mod who;

#[cfg(test)]
mod tests;

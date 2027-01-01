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
pub mod logged_hours;
pub mod lost_read;
mod own_answers;
pub mod own_catalog;
pub mod own_checks;
pub mod own_conditions;
pub mod own_policies;
pub mod own_rows;
pub mod own_scans;
pub mod own_scopes;
pub mod part_limit;
mod questions;
pub mod reads;
mod request_policy;
pub mod sql_lint;
pub mod wait_policy;
pub mod who;

#[cfg(test)]
mod test_capture;
#[cfg(test)]
mod tests;

//! A native scalar counter carries its meaning separately from its name and current value.

mod mssql;
#[cfg(test)]
mod ratios;
#[cfg(test)]
mod schedulers;
pub use mssql::{cpu_profile_header_is_valid, cpu_profile_observation_fits, numa_node_header_is_valid};

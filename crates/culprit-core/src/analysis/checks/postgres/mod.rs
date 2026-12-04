//! PostgreSQL checks and check-side helpers.

pub(crate) mod checkpoint_pressure;
pub(crate) mod config;
pub(crate) mod dead_rows;
pub(crate) mod hot_updates;
pub(crate) mod jit_overhead;
pub(crate) mod multixact_age;
pub(crate) mod parallel_worker_shortfall;
pub(crate) mod table_bloat;
pub(crate) mod xid_age;

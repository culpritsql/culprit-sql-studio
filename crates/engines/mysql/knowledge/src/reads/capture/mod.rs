//! One native capture catalog owns the query family, its acquisition limits and supported instances.
pub mod activity;
pub mod blocking;
pub mod events;
pub mod galera;
pub mod group_replication;
pub mod instance;
pub mod member_log;
pub mod paged;
pub mod progress;
pub mod recipes;
pub mod replica_writers;
pub mod runtime_distributions;
pub mod settings_profile;
pub mod thread_pool;

pub mod profile;
pub mod resources;

pub mod conflict_losers;
pub mod database;

//! PostgreSQL decisions shared by the registered diagnoses.

pub mod config;
mod partitions;
mod relations;

pub(crate) use partitions::{DefaultPartition, default_partition};
pub(crate) use relations::{DisabledAutovacuum, disabled_autovacuum, multixact_age, xid_age};

//! The reads that the pager brings, each in its own file. A list that only PostgreSQL has is a
//! [`ListRead`](super::declaration::ListRead), and the others say themselves how the pager gets them.
pub mod check_constraints;
pub mod cleanup;
pub mod columns;
pub mod foreign_keys;
pub mod indexes;
pub mod instance_operational;
pub mod objects;
pub mod operational;
pub mod partitions;
pub mod replication;
pub mod sequences;
pub mod settings;
pub mod statement_counters;
pub mod statement_definitions;
pub mod statistics;
pub mod tables;
pub mod triggers;

mod definitions;

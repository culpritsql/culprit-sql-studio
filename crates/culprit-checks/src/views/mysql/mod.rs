//! MySQL, MariaDB, Galera, and Group Replication report views.

pub(crate) mod current_request_work;
pub(crate) mod event_jobs;
pub mod galera;
pub mod group_replication;
pub(crate) mod native_failures;
pub(crate) mod replication;
pub mod session_memory;

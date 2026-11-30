//! MySQL and MariaDB operational report preparation.

pub(super) use super::{Snapshot, recorded_operational};

pub(crate) mod galera;
pub(crate) mod group_replication;
